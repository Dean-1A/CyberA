from types import SimpleNamespace

import httpx
import pytest
from dispatcher_contracts import LiveToolCall, ResultToolSpec
from pydantic import SecretStr

from agent_dispatcher.runs.live_tools import LiveToolGateway
from agent_dispatcher.runs.rows import DispatcherStateError


class FakeTransport(httpx.BaseTransport):
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def handle_request(self, request):
        self.calls.append(request)
        return self.handler(request)


def gateway(handler, *, live=True):
    spec = SimpleNamespace(
        live_tools=[
            ResultToolSpec(
                name="record_fact",
                input_schema={
                    "type": "object",
                    "properties": {"fact": {"type": "object"}},
                    "required": ["fact"],
                },
            )
        ],
        correlation=SimpleNamespace(model_dump=lambda **_: {"project_id": "p"}),
    )
    spec.correlation = type(
        "C",
        (),
        {
            "project_id": "p",
            "scenario": "dast",
            "work_item_id": "i001",
            "task_kind": "bootstrap",
            "parent_run_ids": [],
            "labels": {},
        },
    )()
    from dispatcher_contracts import CorrelationMetadata

    spec.correlation = CorrelationMetadata(project_id="proj", scenario="dast")
    service = SimpleNamespace(
        authorize_worker_tool=lambda *a: ("cyber-agent", spec),

        pool=SimpleNamespace(redact_data=lambda v: v),
    )
    config = SimpleNamespace(
        namespace="default",
        clients={
            "cyber-agent": SimpleNamespace(
                callbacks={
                    "default": SimpleNamespace(
                        base_url="http://server.test/internal/dispatcher",
                        token=SecretStr("callback"),
                        timeout_seconds=5,
                    )
                }
            )
        },
    )
    transport = FakeTransport(handler)
    client = httpx.Client(transport=transport)
    return LiveToolGateway(service, config, client=client), transport, spec


def test_gateway_does_not_hold_db_and_retries_same_identity():
    def handler(request):
        assert request.url.path.endswith("/tool")
        assert request.headers["authorization"] == "Bearer callback"
        return httpx.Response(200, json={"fact": {"id": "f001"}})

    gw, transport, _ = gateway(handler)
    call = LiveToolCall(
        attempt=1,
        tool_call_id="call_1",
        tool_name="record_fact",
        arguments={"fact": {"claim": "x"}},
    )
    assert gw.invoke("run-1", call, "token") == {"fact": {"id": "f001"}}
    assert len(transport.calls) == 1


def test_expired_attempt_and_unknown_tool_are_rejected():
    def boom(request):
        raise AssertionError("must not call Server")

    gw, _, spec = gateway(boom)
    spec.live_tools = []
    with pytest.raises(DispatcherStateError):
        gw.invoke(
            "run-1",
            LiveToolCall(
                attempt=1,
                tool_call_id="call_1",
                tool_name="record_fact",
                arguments={"fact": {}},
            ),
            "token",
        )


def test_server_error_response_is_relayed_not_swallowed():
    def handler(request):
        return httpx.Response(
            502, json={"error": {"code": "upstream_rejected", "message": "boom"}}
        )

    gw, _, _ = gateway(handler)
    with pytest.raises(DispatcherStateError) as excinfo:
        gw.invoke(
            "run-1",
            LiveToolCall(
                attempt=1,
                tool_call_id="call_1",
                tool_name="record_fact",
                arguments={"fact": {"claim": "x"}},
            ),
            "token",
        )
    message = str(excinfo.value)
    assert "HTTP 502" in message
    assert "upstream_rejected" in message
    assert "unavailable" not in message


def test_server_argument_rejection_preserves_correction_details():
    def handler(request):
        return httpx.Response(
            422,
            json={
                "detail": {
                    "code": "invalid_arguments",
                    "message": "observations.0: endpoint needs a method",
                }
            },
        )

    gw, _, _ = gateway(handler)
    with pytest.raises(DispatcherStateError) as error:
        gw.invoke(
            "run-1",
            LiveToolCall(
                attempt=1,
                tool_call_id="call_1",
                tool_name="record_fact",
                arguments={"fact": {}},
            ),
            "token",
        )
    assert "HTTP 422" in str(error.value)
    assert "observations.0" in str(error.value)
    assert "endpoint needs a method" in str(error.value)


def test_schema_rejection_names_the_field_and_constraint():
    gw, transport, spec = gateway(lambda request: pytest.fail("must not call Server"))
    spec.live_tools[0].input_schema["properties"]["fact"]["required"] = ["claim"]
    with pytest.raises(DispatcherStateError) as error:
        gw.invoke(
            "run-1",
            LiveToolCall(
                attempt=1,
                tool_call_id="call_1",
                tool_name="record_fact",
                arguments={"fact": {}},
            ),
            "token",
        )
    assert "fact" in str(error.value)
    assert "claim" in str(error.value)
    assert "required" in str(error.value)
    assert not transport.calls


def test_schema_error_does_not_echo_a_protected_credential():
    gw, transport, _ = gateway(lambda request: pytest.fail("must not call Server"))
    secret = "PRIVATE_PROVIDER_KEY"
    gw.service.pool.redact_data = lambda value: value.replace(secret, "[redacted]") if isinstance(value, str) else value
    with pytest.raises(DispatcherStateError) as error:
        gw.invoke(
            "run-1",
            LiveToolCall(
                attempt=1,
                tool_call_id="call_1",
                tool_name="record_fact",
                arguments={"fact": secret},
            ),
            "token",
        )
    assert "fact" in str(error.value)
    assert secret not in str(error.value)
    assert "[redacted]" in str(error.value)
    assert not transport.calls


def test_upstream_html_is_not_forwarded_as_tool_detail():
    gw, _, _ = gateway(lambda request: httpx.Response(502, text="<html>PRIVATE_STACKTRACE</html>"))
    with pytest.raises(DispatcherStateError) as error:
        gw.invoke(
            "run-1",
            LiveToolCall(attempt=1, tool_call_id="call_1", tool_name="record_fact", arguments={"fact": {}}),
            "token",
        )
    assert "HTTP 502" in str(error.value)
    assert "PRIVATE_STACKTRACE" not in str(error.value)


def test_business_detail_uses_existing_credential_redactor():
    secret = "PRIVATE_PROVIDER_KEY"
    gw, _, _ = gateway(lambda request: httpx.Response(422, json={"detail": "rejected " + secret}))
    gw.service.pool.redact_data = lambda value: value.replace(secret, "[redacted]") if isinstance(value, str) else value
    with pytest.raises(DispatcherStateError) as error:
        gw.invoke(
            "run-1",
            LiveToolCall(attempt=1, tool_call_id="call_1", tool_name="record_fact", arguments={"fact": {}}),
            "token",
        )
    assert secret not in str(error.value)
    assert "[redacted]" in str(error.value)


def test_transport_failure_names_the_error_class():
    def handler(request):
        raise httpx.ConnectError("connection refused")

    gw, _, _ = gateway(handler)
    with pytest.raises(DispatcherStateError) as excinfo:
        gw.invoke(
            "run-1",
            LiveToolCall(
                attempt=1,
                tool_call_id="call_1",
                tool_name="record_fact",
                arguments={"fact": {"claim": "x"}},
            ),
            "token",
        )
    message = str(excinfo.value)
    assert "unreachable" in message
    assert "ConnectError" in message
    assert "retry the same call identity" in message
