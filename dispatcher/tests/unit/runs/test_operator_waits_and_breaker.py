"""Tests for InfraCircuitBreaker and browser-decoupled operator_question waits."""

import time

import httpx
import pytest
from dispatcher_contracts import LiveToolCall

from agent_dispatcher.runs.human_waits import HumanLoginWaits
from agent_dispatcher.runs.live_tools import InfraCircuitBreaker, LiveToolGateway
from agent_dispatcher.runs.rows import DispatcherConflict, DispatcherStateError


def test_infra_circuit_breaker_trips_resets_and_expires():
    now = [100.0]
    breaker = InfraCircuitBreaker(threshold=3, ttl_seconds=60, clock=lambda: now[0])
    assert breaker.is_open("r1", 1, "record_fact") is False
    assert breaker.record_failure("r1", 1, "record_fact") == 1
    assert breaker.record_failure("r1", 1, "record_fact") == 2
    assert breaker.is_open("r1", 1, "record_fact") is False
    assert breaker.record_failure("r1", 1, "record_fact") == 3
    assert breaker.is_open("r1", 1, "record_fact") is True
    # Other tools on the same attempt are unaffected
    assert breaker.is_open("r1", 1, "ask_operator") is False
    # Success resets
    breaker.record_success("r1", 1, "record_fact")
    assert breaker.is_open("r1", 1, "record_fact") is False
    # TTL expiry resets stale failures
    for _ in range(3):
        breaker.record_failure("r1", 1, "record_fact")
    assert breaker.is_open("r1", 1, "record_fact") is True
    now[0] += 61.0
    assert breaker.is_open("r1", 1, "record_fact") is False


def test_human_waits_accepts_operator_question_oreq_and_answered():
    now = [1000.0]
    waits = HumanLoginWaits(clock=lambda: now[0])
    req_id = "oreq-0123456789ab"
    waits.observe(
        "r1",
        1,
        {
            "request_id": req_id,
            "run_id": "r1",
            "attempt": 1,
            "status": "pending",
            "pending": True,
            "expires_at": 1600.0,
        },
    )
    assert waits.active("r1", 1) == [req_id]
    now[0] = 1045.0
    waits.observe(
        "r1",
        1,
        {
            "request_id": req_id,
            "run_id": "r1",
            "attempt": 1,
            "status": "answered",
            "pending": False,
            "expires_at": 1600.0,
            "answer": "OTP=849201",
        },
    )
    assert waits.active("r1", 1) == []
    assert waits.finished("r1", 1, req_id) is True
    assert waits.intervals("r1", 1) == [(1000.0, 1045.0)]


def test_gateway_infra_breaker_trips_on_503_and_allows_ask_operator_wait(
    config, run_spec
):
    from types import SimpleNamespace

    spec = SimpleNamespace(
        run_id=run_spec.run_id,
        correlation=run_spec.correlation,
        live_tools=[
            SimpleNamespace(
                name="record_fact",
                description="save fact",
                input_schema={"type": "object"},
            ),
            SimpleNamespace(
                name="ask_operator",
                description="ask human",
                input_schema={"type": "object"},
            ),
        ],
    )

    class StubService:
        pool = SimpleNamespace(redact_data=lambda x: x)

        def authorize_worker_tool(self, run_id, attempt, capability):
            return "cyber-agent", spec

    calls = {"n": 0}
    expires = time.time() + 600

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if request.url.path.endswith("/tool-waits/oreq-abcdef012345"):
            return httpx.Response(
                200,
                json={
                    "request_id": "oreq-abcdef012345",
                    "run_id": spec.run_id,
                    "attempt": 1,
                    "status": "answered",
                    "pending": False,
                    "expires_at": expires,
                    "answer": "123456",
                },
            )
        body = request.read()
        if b'"ask_operator"' in body:
            return httpx.Response(
                200,
                json={
                    "request_id": "oreq-abcdef012345",
                    "run_id": spec.run_id,
                    "attempt": 1,
                    "status": "pending",
                    "pending": True,
                    "expires_at": expires,
                    "_dispatcher_wait": {
                        "kind": "operator_question",
                        "request_id": "oreq-abcdef012345",
                        "run_id": spec.run_id,
                        "attempt": 1,
                        "expires_at": expires,
                        "poll_after_seconds": 2,
                    },
                },
            )
        return httpx.Response(503, json={"detail": "backend down"})

    gateway = LiveToolGateway(
        StubService(),
        config,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    # First 2 failures raise DispatcherStateError; 3rd trips circuit breaker
    for idx in range(2):
        with pytest.raises(DispatcherStateError, match="HTTP 503"):
            gateway.invoke(
                spec.run_id,
                LiveToolCall(
                    attempt=1, tool_call_id=f"c{idx}", tool_name="record_fact", arguments={}
                ),
                "cap",
            )
    with pytest.raises(DispatcherConflict, match="infrastructure_blocked") as tripped:
        gateway.invoke(
            spec.run_id,
            LiveToolCall(
                attempt=1, tool_call_id="c2", tool_name="record_fact", arguments={}
            ),
            "cap",
        )
    # The hint must not name a tool the Run may not expose (ask_operator is opt-in).
    assert "ask_operator" not in str(tripped.value)
    assert "end this Run as infrastructure_blocked" in str(tripped.value)
    # 4th call short-circuits without hitting the backend
    before = calls["n"]
    with pytest.raises(DispatcherConflict, match="infrastructure_blocked"):
        gateway.invoke(
            spec.run_id,
            LiveToolCall(
                attempt=1, tool_call_id="c3", tool_name="record_fact", arguments={}
            ),
            "cap",
        )
    assert calls["n"] == before

    # ask_operator is NOT blocked by record_fact's breaker and enters operator_question wait
    wait_resp = gateway.invoke(
        spec.run_id,
        LiveToolCall(
            attempt=1, tool_call_id="ask1", tool_name="ask_operator", arguments={}
        ),
        "cap",
    )
    assert wait_resp["request_id"] == "oreq-abcdef012345"
    polled = gateway.wait_status(spec.run_id, 1, "oreq-abcdef012345", "cap")
    assert polled["status"] == "answered"
    assert polled["answer"] == "123456"
