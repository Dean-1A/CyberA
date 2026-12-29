"""Dispatcher relay for result preflight: a verdict, or "unchecked" fallback."""

import json
from types import SimpleNamespace

import httpx
import pytest
from dispatcher_contracts import (
    AgentBudget,
    CorrelationMetadata,
    ExecutionPolicy,
    ResultPreflight,
    ResultToolSpec,
)
from fastapi.testclient import TestClient
from pydantic import SecretStr

from agent_dispatcher.api.app import create_app
from agent_dispatcher.config import CallbackConfig
from agent_dispatcher.llm.registry import ModelRegistry
from agent_dispatcher.runs.result_preflight import ResultPreflightGateway
from agent_dispatcher.runs.rows import DispatcherConflict
from agent_dispatcher.runs.service import RunService
from tests.fixtures.llm_pool import initial_change
from tests.fixtures.llm_pool import pool_db as disposable_pool_db

pool_db = disposable_pool_db
SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string"}},
    "required": ["summary"],
}


def preflight(handler, **callback):
    spec = SimpleNamespace(
        result_tools=[ResultToolSpec(name="finish_intent", input_schema=SCHEMA)],
        correlation=CorrelationMetadata(
            project_id="proj", scenario="sast_graph", task_kind="execute"
        ),
    )
    authorized = []

    def authorize(*args):
        authorized.append(args)
        return "cyber-agent", spec

    service = SimpleNamespace(
        authorize_worker_tool=authorize,
        pool=SimpleNamespace(
            redact_data=lambda value: json.loads(
                json.dumps(value).replace("sk-pool", "[REDACTED]")
            ),
            redact=lambda value: value.replace("sk-pool", "[REDACTED]"),
        ),
    )
    config = SimpleNamespace(
        namespace="tenant-a",
        clients={
            "cyber-agent": SimpleNamespace(
                callbacks={
                    "local": CallbackConfig(
                        base_url="http://server.test/internal/dispatcher/",
                        token=SecretStr("callback-secret"),
                        **callback,
                    )
                }
            )
        },
    )
    calls = []

    def record(request):
        calls.append(request)
        return handler(request)

    client = httpx.Client(transport=httpx.MockTransport(record))
    return ResultPreflightGateway(service, config, client=client), calls, authorized


def check(gateway, arguments=None, tool="finish_intent", run_id="proj/run-1"):
    return gateway.check(
        run_id,
        2,
        "worker-token",
        tool,
        {"summary": "done"} if arguments is None else arguments,
    )


def test_verdict_is_relayed_with_callback_route_and_auth():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "accepted": False,
                "repairable": True,
                "message": "save the review result before finishing (sk-pool)",
            },
        )

    gateway, calls, authorized = preflight(handler)
    assert check(gateway) == {
        "checked": True,
        "accepted": False,
        "repairable": True,
        "message": "save the review result before finishing ([REDACTED])",
    }
    assert authorized == [("proj/run-1", 2, "worker-token")]
    (request,) = calls
    # Beside /result and /tool; the run id travels in the body, not the path.
    assert str(request.url) == "http://server.test/internal/dispatcher/result-preflight"
    assert request.headers["authorization"] == "Bearer callback-secret"
    assert request.headers["x-dispatcher-namespace"] == "tenant-a"
    body = json.loads(request.content)
    assert body == {
        "run_id": "proj/run-1",
        "correlation": body["correlation"],
        "attempt": 2,
        "result": {"tool_name": "finish_intent", "arguments": {"summary": "done"}},
    }
    # Exactly the shared strict contract: no extra fields for the owner to refuse.
    assert ResultPreflight.model_validate(body).correlation.scenario == "sast_graph"
    # Short: an unreachable owner must not hold the Agent's tool call.
    assert request.extensions["timeout"]["read"] == 10


def test_accepted_verdict():
    gateway, _, _ = preflight(lambda _: httpx.Response(200, json={"accepted": True}))
    assert check(gateway) == {
        "checked": True,
        "accepted": True,
        "repairable": False,
        "message": "",
    }


def test_local_rejections_need_no_business_owner():
    gateway, calls, _ = preflight(lambda _: pytest.fail("owner must not be asked"))
    assert check(gateway, {"other": 1}) == {
        "checked": True,
        "accepted": False,
        "repairable": True,
        "message": "result schema rejected: 'summary' is a required property",
    }
    assert check(gateway, tool="finish_decide")["message"] == (
        "result tool is not allowed by this run"
    )
    assert check(gateway, {"summary": "sk-pool"})["message"] == (
        "result must not contain pool credentials"
    )
    assert calls == []


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(404, json={"detail": "Not Found"}),  # older cyber-agent
        httpx.Response(405),
        httpx.Response(409, json={"detail": "correlation mismatch"}),
        httpx.Response(422, json={"detail": "bad body"}),
        httpx.Response(503),
        httpx.Response(200, text="<html>proxy</html>"),
        httpx.Response(200, json={"accepted": True, "repairable": True}),
    ],
)
def test_non_verdict_responses_are_unchecked(response):
    gateway, calls, _ = preflight(lambda _: response)
    assert check(gateway) == {"checked": False}
    assert len(calls) == 1


@pytest.mark.parametrize(
    "error", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow")]
)
def test_unreachable_or_slow_owner_is_unchecked(error):
    def handler(request):
        raise error

    gateway, _, _ = preflight(handler)
    assert check(gateway) == {"checked": False}


def test_disabled_or_adjusted_route():
    gateway, calls, _ = preflight(
        lambda _: pytest.fail("disabled"), result_preflight_path=None
    )
    assert check(gateway) == {"checked": False}
    assert calls == []
    gateway, calls, _ = preflight(
        lambda _: httpx.Response(200, json={"accepted": True}),
        result_preflight_path="checks/result",
        result_preflight_timeout_seconds=3,
        timeout_seconds=2,
    )
    check(gateway, run_id="r1")
    assert calls[0].url.path == "/internal/dispatcher/checks/result"
    assert calls[0].extensions["timeout"]["read"] == 2


@pytest.fixture
def worker(pool_db, config, run_spec):
    ModelRegistry(pool_db, config).apply(initial_change())
    service = RunService(pool_db, config)
    spec = run_spec.model_copy(
        update={"execution": ExecutionPolicy(agent_budget=AgentBudget())}
    )
    service.create(spec, client_id="cyber-agent")
    return service, service.claim_next("replica"), pool_db


def test_http_route_authorizes_attempt_and_relays(worker, config):
    service, claimed, database = worker
    path = f"/v1/runtime/runs/{claimed.run_id}/result-preflight"
    owner_calls = []

    def owner(request):
        owner_calls.append(request)
        return httpx.Response(
            200, json={"accepted": False, "repairable": True, "message": "save first"}
        )

    with TestClient(create_app(config, database=database)) as client:
        client.app.state.result_preflight.client = httpx.Client(
            transport=httpx.MockTransport(owner)
        )
        body = {
            "attempt": claimed.attempt,
            "tool_name": "submit_result",
            "arguments": {"fact": "found"},
        }
        headers = {"Authorization": f"Bearer {claimed.tool_token}"}
        response = client.post(path, json=body, headers=headers)
        assert response.status_code == 200
        assert response.json() == {
            "checked": True,
            "accepted": False,
            "repairable": True,
            "message": "save first",
        }
        assert owner_calls[0].url.path == "/internal/dispatcher/result-preflight"
        sent = ResultPreflight.model_validate_json(owner_calls[0].content)
        assert sent.run_id == claimed.run_id and sent.attempt == claimed.attempt
        assert sent.correlation == claimed.spec.correlation
        assert sent.result.model_dump() == {
            "tool_name": "submit_result",
            "arguments": {"fact": "found"},
        }
        assert (
            client.post(
                path, json=body, headers={"Authorization": "Bearer wrong"}
            ).status_code
            == 401
        )
        assert (
            client.post(path, json={**body, "attempt": 2}, headers=headers).status_code
            == 409
        )
        # Nothing was recorded: the Run is still waiting for its result.
        run = service.get(claimed.run_id)
        assert run.status.value not in {"result_pending_ack", "succeeded"}
    assert len(owner_calls) == 1


def test_finished_attempt_cannot_be_checked(worker):
    service, claimed, _ = worker
    gateway = ResultPreflightGateway(
        service,
        service.config,
        client=httpx.Client(transport=httpx.MockTransport(lambda _: pytest.fail())),
    )
    service.cancel(claimed.run_id, "cyber-agent", "done")
    with pytest.raises(DispatcherConflict):
        gateway.check(
            claimed.run_id,
            claimed.attempt,
            claimed.tool_token,
            "submit_result",
            {"fact": "x"},
        )
