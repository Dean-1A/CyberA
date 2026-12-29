"""A login freezes its worker, not a gateway HTTP thread or another Run."""

from types import SimpleNamespace

import httpx
import pytest
from dispatcher_contracts import CorrelationMetadata, LiveToolCall, ResultToolSpec
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import SecretStr

from agent_dispatcher.api.routes.live_tools import create_live_tools_router
from agent_dispatcher.runs import live_tools
from agent_dispatcher.runs.human_waits import HumanLoginWaits
from agent_dispatcher.runs.live_tools import LiveToolGateway, LoginWaitUnavailable
from agent_dispatcher.runs.rows import (
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherNotFound,
    DispatcherStateError,
)


@pytest.fixture
def rig(monkeypatch):
    now = [1000.0]
    marker = {
        "kind": "human_login",
        "request_id": "lreq-012345abcdef",
        "run_id": "run-a",
        "attempt": 1,
        "expires_at": 2800.0,
        "poll_after_seconds": 2,
    }
    body = {
        **{k: v for k, v in marker.items() if k not in {"kind", "poll_after_seconds"}},
        "status": "pending",
        "pending": True,
        "note": "Waiting for human; never credentials",
    }
    spec = SimpleNamespace(
        correlation=CorrelationMetadata(project_id="project", scenario="dast"),
        live_tools=[
            ResultToolSpec(name=name, input_schema={"type": "object"})
            for name in ("browser_login", "record_fact")
        ],
    )
    state = SimpleNamespace(active=True, control=None, polls=[], now=now, body=body, receipt=dict(body), marker=marker, wait_finished=False)

    def authorize(*args):
        if not state.active:
            raise DispatcherConflict("attempt capability is expired or revoked")
        return "cyber-agent", spec

    service = SimpleNamespace(
        authorize_worker_tool=authorize,

        pool=SimpleNamespace(redact_data=lambda value: value),
        poll_control=lambda *args: state.control,
        human_waits=HumanLoginWaits(clock=lambda: now[0]),
    )
    config = SimpleNamespace(
        namespace="test-scope",
        clients={
            "cyber-agent": SimpleNamespace(callbacks={
                "local": SimpleNamespace(
                    base_url="http://business.test/internal/dispatcher",
                    token=SecretStr("callback-token"), timeout_seconds=15,
                )
            })
        },
    )

    def handler(request):
        state.polls.append(request)
        assert request.headers["Authorization"] == "Bearer callback-token"
        assert request.headers["X-Dispatcher-Namespace"] == "test-scope"
        if request.url.path.endswith("/tool") and not state.wait_finished:
            return httpx.Response(200, json={**state.receipt, "_dispatcher_wait": state.marker})
        return state.handler(request)

    state.handler = lambda request: httpx.Response(200, json=state.body)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    state.gateway = LiveToolGateway(service, config, client=client)
    state.service = service
    state.call = LiveToolCall(
        attempt=1, tool_call_id="call-login", tool_name="browser_login",
        arguments={"action": "request_credential", "session_id": "session"},
    )
    monkeypatch.setattr(live_tools, "time", SimpleNamespace(time=lambda: now[0]))
    yield state
    client.close()


def test_short_scoped_polls_wait_then_resume_only_the_requesting_worker(rig):
    gw = rig.gateway
    result = gw.invoke("run-a", rig.call, "worker-token")
    assert result["_dispatcher_wait"] == rig.marker
    assert len(rig.polls) == 1  # No HTTP request waits for the operator.
    assert gw.human_waits.active("run-a", 1) == [rig.body["request_id"]]
    rig.now[0] += 600
    assert gw.wait_status("run-a", 1, rig.body["request_id"], "worker-token")["pending"]
    rig.body.update(status="handed_back", pending=False)
    assert gw.wait_status("run-a", 1, rig.body["request_id"], "worker-token")["status"] == "handed_back"
    assert gw.human_waits.active("run-a", 1) == []
    assert rig.polls[-1].extensions["timeout"]["read"] == 3
    assert gw.human_waits.intervals("other-run", 1) == []
    assert gw.human_waits.intervals("run-a", 2) == []


def test_new_side_effect_tools_are_rejected_while_this_run_waits(rig):
    rig.gateway.invoke("run-a", rig.call, "token")
    other = rig.call.model_copy(update={"tool_name": "record_fact", "tool_call_id": "new"})
    with pytest.raises(DispatcherConflict, match="waiting for human"):
        rig.gateway.invoke("run-a", other, "token")
    assert len(rig.polls) == 1


@pytest.mark.parametrize("status,error", [(404, DispatcherNotFound), (409, DispatcherConflict)])
def test_terminal_callback_finishes_the_wait_and_unblocks_other_tools(rig, status, error):
    """A 404/409 poll is proof the request is gone: without finishing the
    tracked wait every other live tool stays blocked until the deadline."""
    rig.gateway.invoke("run-a", rig.call, "token")
    assert gw_active(rig) == [rig.body["request_id"]]
    rig.handler = lambda request: httpx.Response(status, text="gone")
    with pytest.raises(error):
        rig.gateway.wait_status("run-a", 1, rig.body["request_id"], "token")
    assert gw_active(rig) == []
    rig.wait_finished = True  # The business side would not re-mark a finished wait.
    rig.handler = lambda request: httpx.Response(200, json=rig.body)
    other = rig.call.model_copy(update={"tool_name": "record_fact", "tool_call_id": "after"})
    rig.gateway.invoke("run-a", other, "token")  # Not blocked after the proof.


def gw_active(rig):
    return rig.gateway.human_waits.active("run-a", 1)


@pytest.mark.parametrize("status,error", [(401, DispatcherAuthError), (403, DispatcherAuthError), (404, DispatcherNotFound), (409, DispatcherConflict), (503, LoginWaitUnavailable)])
def test_terminal_auth_errors_are_not_retried_as_success(rig, status, error):
    rig.handler = lambda request: httpx.Response(status, text="secret-do-not-relay")
    with pytest.raises(error) as caught:
        rig.gateway.wait_status("run-a", 1, rig.body["request_id"], "token")
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize("field,value", [("run_id", "run-b"), ("attempt", 2), ("request_id", "lreq-abcdef012345"), ("pending", False), ("expires_at", 5000)])
def test_callback_must_not_wake_another_run_or_extend_its_deadline(rig, field, value):
    rig.body[field] = value
    with pytest.raises(DispatcherStateError):
        rig.gateway.wait_status("run-a", 1, "lreq-012345abcdef", "token")


def test_lease_lost_during_callback_cannot_resume_stale_agent(rig):
    def revoked(request):
        rig.active = False
        return httpx.Response(200, json={**rig.body, "status": "handed_back", "pending": False})

    rig.handler = revoked
    with pytest.raises(DispatcherConflict, match="expired or revoked"):
        rig.gateway.wait_status("run-a", 1, rig.body["request_id"], "token")
    assert rig.gateway.human_waits.intervals("run-a", 1) == []


@pytest.mark.parametrize("kind", ["stop", "checkpoint"])
def test_operator_control_interrupts_wait_without_consuming_control(rig, kind):
    rig.control = {"kind": kind, "id": "control-1"}
    with pytest.raises(DispatcherConflict, match="stop or checkpoint"):
        rig.gateway.wait_status("run-a", 1, rig.body["request_id"], "token")
    assert rig.polls == [] and rig.control["id"] == "control-1"


def test_replayed_old_pending_marker_refreshes_final_status_without_new_wait(rig):
    rig.gateway.invoke("run-a", rig.call, "token")
    rig.now[0] = 2900
    rig.handler = lambda request: httpx.Response(200, json={**rig.body, "status": "submitted", "pending": False})
    result = rig.gateway.invoke("run-a", rig.call, "token")
    assert result["status"] == "submitted" and "_dispatcher_wait" not in result
    assert not rig.gateway.human_waits.active("run-a", 1)


def test_original_identity_replay_after_handoff_returns_final_not_a_new_wait(rig):
    rig.gateway.invoke("run-a", rig.call, "token")
    rig.now[0] += 60
    rig.body.update(status="handed_back", pending=False)
    rig.gateway.wait_status("run-a", 1, rig.body["request_id"], "token")
    assert rig.gateway.invoke("run-a", rig.call, "token")["status"] == "handed_back"
    assert rig.gateway.human_waits.active("run-a", 1) == []
    assert rig.gateway.human_waits.intervals("run-a", 1) == [(1000.0, 1060.0)]


@pytest.mark.parametrize("status", ["cancelled", "expired", "discarded"])
def test_failed_original_identity_replay_is_not_an_ordinary_success(rig, status):
    rig.gateway.invoke("run-a", rig.call, "token")
    rig.now[0] += 60
    rig.body.update(status=status, pending=False)
    rig.gateway.wait_status("run-a", 1, rig.body["request_id"], "token")
    with pytest.raises(DispatcherConflict, match="did not complete"):
        rig.gateway.invoke("run-a", rig.call, "token")


def test_operator_no_account_replay_preserves_reason_without_handoff(rig):
    rig.gateway.invoke("run-a", rig.call, "token")
    rig.now[0] += 60
    rig.body.update(status="cancelled", pending=False, reason="operator_no_account", handed_back=False)
    result = rig.gateway.wait_status("run-a", 1, rig.body["request_id"], "token")
    assert result["reason"] == "operator_no_account" and result["handed_back"] is False
    replayed = rig.gateway.invoke("run-a", rig.call, "token")
    assert replayed["status"] == "cancelled" and replayed["reason"] == "operator_no_account"
    assert "_dispatcher_wait" not in replayed
    assert not rig.gateway.human_waits.active("run-a", 1)


def test_expired_pending_receipt_cannot_return_a_submitting_success(rig):
    rig.gateway.invoke("run-a", rig.call, "token")
    rig.now[0] = 2900
    rig.body.update(status="submitting", pending=True)
    with pytest.raises(DispatcherConflict, match="did not complete"):
        rig.gateway.invoke("run-a", rig.call, "token")


def test_wait_route_uses_scoped_worker_auth_and_returns_transient_503(rig):
    def capability(authorization: str | None = Header(default=None)):
        if authorization != "Bearer worker-token":
            raise HTTPException(401)
        return "worker-token"

    app = FastAPI()
    app.include_router(create_live_tools_router(
        rig.gateway,
        SimpleNamespace(approval_capability=capability, client_id=lambda: "cyber-agent"),
    ))
    rig.body["run_id"] = "project/g001/execute/i006"
    path = "/v1/runtime/runs/project/g001/execute/i006/tool-waits/lreq-012345abcdef?attempt=1"
    with TestClient(app) as client:
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer worker-token"}).status_code == 200
        rig.handler = lambda request: httpx.Response(503)
        response = client.get(path, headers={"Authorization": "Bearer worker-token"})
        assert response.status_code == 503
