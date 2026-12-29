"""Project browser contracts, admission and human takeover lifecycle."""

import json
from types import SimpleNamespace

import httpx
import jsonschema
import pytest
from dispatcher_contracts import ExecutionPolicy, RuntimeSpec
from pydantic import ValidationError

from cyber_agent.core import login_requests
from cyber_agent.core.errors import DependencyUnavailable, StateConflict
from cyber_agent.core.project_browser import ProjectBrowsers, Work
from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus, ProjectType
from cyber_agent.core.runs.client import DispatcherClient, DispatcherServerConfig
from cyber_agent.scenarios.investigation import browser_policy as policy
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject
from cyber_agent.scenarios.investigation.dast.project_browser import (
    ProjectLoginArguments,
    tool_spec,
)
from cyber_agent.scenarios.investigation.fgs import results as fgs_results
from cyber_agent.scenarios.investigation.fgs import scheduler, tools
from cyber_agent.scenarios.investigation.live_tools import tool_specs
from cyber_agent.scenarios.investigation.results import (
    RESULT_MODELS,
    SaveCheckpointArguments,
)
from tests.binding_support import binding_stub


class Client:
    def __init__(self):
        self.calls = []
        self.human = False
        self.epoch = "epoch-one"
        self.cancelled = []
        self.fail_takeover = self.fail_cancel = False

    def close(self):
        pass

    def cancel_run(self, run_id, reason, **kwargs):
        if self.fail_cancel:
            raise httpx.ConnectError("fixture outage")
        self.cancelled.append((run_id, kwargs))
        self.human = False
        return SimpleNamespace(browser_released=True)

    def get_run(self, run_id, **kwargs):
        return SimpleNamespace(browser_released=True)

    def browser_command(self, run, attempt, operation, **kwargs):
        self.calls.append((run, attempt, operation, kwargs))
        if operation == "status":
            return {"epoch": self.epoch, "session_id": "the-worker-page"}
        assert kwargs["epoch"] == self.epoch
        if operation == "takeover":
            self.human = True
            if self.fail_takeover:
                raise httpx.ReadTimeout("fixture lost reply")
        if operation == "handback":
            self.human = False
        if operation == "human":
            assert self.human
            if kwargs["arguments"]["action"] == "screenshot":
                return {"image": "fake-image", "mimeType": "image/png"}
        return {"human": self.human}


class PreparedClient(Client):
    def __init__(self):
        super().__init__()
        self.preparations = []
        self.lose_prepare_reply = True
        self.prepared = None

    def prepare_browser(self, project_id, *, timeout=None, **arguments):
        self.preparations.append((json.loads(json.dumps(arguments)), timeout))
        self.prepared = {
            "project_id": project_id, "run_id": f"{project_id}/login/{arguments['ticket']}",
            "attempt": 1, "epoch": self.epoch, "human": True, "control": "human",
            "human_account": arguments["account"], "human_ticket": arguments["ticket"],
        }
        self.human = True
        if self.lose_prepare_reply:
            self.lose_prepare_reply = False
            raise httpx.ReadTimeout("prepared but reply was lost")
        return self.prepared

    def browser_command(self, run, attempt, operation, **kwargs):
        if operation == "status":
            self.calls.append((run, attempt, operation, kwargs))
            return self.prepared
        return super().browser_command(run, attempt, operation, **kwargs)



def takeover(browsers, session, reason):
    request = browsers.request_human(session, reason)
    if request["created"]:
        browsers.activate(session, request)
        login_requests.activate(request["request_id"])
    return request



def hand_back(browsers, sid):
    """The handback route without its business lock: begin, then confirm and finalize."""
    pending = browsers.begin_handback(sid)
    return pending if isinstance(pending, dict) else browsers.complete_handback(pending)


@pytest.fixture
def rig():
    client = Client()
    browsers = ProjectBrowsers(lambda _config: client)
    yield browsers, client
    for session in list(browsers._sessions.values()):
        if session.request_id:
            login_requests.discard(session.request_id)



def test_takeover_is_the_existing_worker_page_and_never_exports(rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "project/g/execute/step", 1)
    request = takeover(browsers, session, "请登录当前页面")
    assert request["pending"] and session.human
    assert browsers.screenshot(session.id)["image"] == "fake-image"
    browsers.human_action(session.id, "click", x=12, y=16)
    result = hand_back(browsers, session.id)
    assert result["handed_back"] and not session.human and not client.human
    assert [call[2] for call in client.calls] == [
        "status",
        "takeover",
        "human",
        "human",
        "handback",
    ]
    assert all(call[0] == session.run_id for call in client.calls)



def test_repeat_request_and_handback_do_not_create_another_login(rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "project/g/execute/step", 1)
    first = takeover(browsers, session, "登录")
    assert takeover(browsers, session, "重复")["request_id"] == first["request_id"]
    hand_back(browsers, session.id)
    repeated = takeover(browsers, session, "重复")
    assert repeated["request_id"] == first["request_id"]
    assert repeated["status"] == "handed_back"
    assert [c[2] for c in client.calls].count("takeover") == 1



def test_run_attempt_and_control_epoch_separate_control_not_identity(rig):
    browsers, client = rig
    one = browsers.ensure(None, "project", "run-a", 1)
    assert browsers.ensure(None, "project", "run-a", 1) is one
    two = browsers.ensure(None, "project", "run-b", 1)
    assert two.id != one.id
    assert (
        client.calls == []
    )  # Local metadata allocation never holds a DB lock over IPC.
    request = takeover(browsers, one, "登录")
    client.epoch = "epoch-restarted"
    with pytest.raises(StateConflict):
        browsers.activate(one, request)
    assert (
        one.epoch == "epoch-one"
    )  # An old UI link must not silently bind a new epoch.
    assert one.cancel_pending and not client.cancelled
    browsers.recover()
    assert client.cancelled[0][1]["environment_action"] == "retain"
    with pytest.raises(StateConflict):
        browsers.get_session(one.id, "run-b")
    with pytest.raises(StateConflict):
        browsers.get_session(one.id, "run-a", attempt=2)



def test_close_only_hands_back_and_cancels_request(rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run-a", 1)
    request = takeover(browsers, session, "登录")
    browsers.close(session.id, run_id="run-a", attempt=1)
    assert login_requests.status(request["request_id"])["status"] == "cancelled"
    assert not session.human
    assert session.close_pending and [c[2] for c in client.calls] == ["status", "takeover"]
    browsers.recover()
    assert [c[2] for c in client.calls] == ["status", "takeover", "handback"]



def test_screenshot_and_done_require_live_human_control(rig):
    browsers, _ = rig
    session = browsers.ensure(None, "project", "run-a", 1)
    with pytest.raises(StateConflict):
        browsers.screenshot(session.id)
    with pytest.raises(StateConflict):
        hand_back(browsers, session.id)


def service_error(code, status=409):
    request = httpx.Request("POST", "http://dispatcher/browser")
    response = httpx.Response(status, json={"detail": code}, request=request)
    return httpx.HTTPStatusError(code, request=request, response=response)


def service_status(session, **overrides):
    return {
        "project_id": session.project_id, "run_id": session.run_id,
        "attempt": session.attempt, "epoch": session.epoch,
        "human_account": session.account, "human_ticket": session.request_id,
        "human": True, "control": "human", **overrides,
    }


def test_done_replays_local_terminal_result_without_worker_call(rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    first = hand_back(browsers, session.id)
    assert hand_back(browsers, session.id) == first
    assert [c[2] for c in client.calls].count("handback") == 1


def test_lost_handback_reply_reuses_its_identity_and_stops_input(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    original = client.browser_command
    ids = []

    def command(run, attempt, operation, **kwargs):
        if operation == "handback":
            ids.append(kwargs["request_id"])
            if len(ids) == 1:
                client.human = False
                raise httpx.ReadTimeout("reply lost")
        return original(run, attempt, operation, **kwargs)

    monkeypatch.setattr(client, "browser_command", command)
    with pytest.raises(DependencyUnavailable) as exc:
        hand_back(browsers, session.id)
    assert exc.value.code == "browser_transport_error"
    assert login_requests.status(request["request_id"])["pending"]
    for action in [lambda: browsers.screenshot(session.id), lambda: browsers.human_action(session.id, "click")]:
        with pytest.raises(StateConflict) as exc:
            action()
        assert exc.value.code == "browser_handback_pending"
    result = browsers.reconcile(request["request_id"], run_id="run", attempt=1)
    assert result["pending"] and session.handback_receipt is not None
    result = browsers.finish_handback(session)
    assert result["status"] == "handed_back" and result["handed_back"]
    assert ids == [f"handback-{request['request_id']}"] * 2
    assert not client.cancelled


def test_done_never_overwrites_concurrent_operator_cancellation(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    original = client.browser_command

    def command(run, attempt, operation, **kwargs):
        if operation == "handback":
            login_requests.cancel(request["request_id"], run_id=run, attempt=attempt, reason="operator_no_account")
        return original(run, attempt, operation, **kwargs)

    monkeypatch.setattr(client, "browser_command", command)
    result = hand_back(browsers, session.id)
    assert result["status"] == "cancelled" and not result["handed_back"]
    assert result["reason"] == "operator_no_account"


@pytest.mark.parametrize("code", ["frame_unavailable", "timeout", "transport_error"])
def test_transient_frame_failure_keeps_takeover_and_accepts_next_frame(monkeypatch, rig, code):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    original = client.browser_command

    def fail(*args, **kwargs):
        raise service_error(code)

    monkeypatch.setattr(client, "browser_command", fail)
    with pytest.raises((StateConflict, DependencyUnavailable)) as exc:
        browsers.screenshot(session.id)
    assert exc.value.code == f"browser_{code}"
    assert login_requests.status(request["request_id"])["pending"]
    assert session.human and not session.recovery_required and not session.cancel_pending
    assert not client.cancelled
    monkeypatch.setattr(client, "browser_command", original)
    assert browsers.screenshot(session.id)["image"] == "fake-image"
    browsers.human_action(session.id, "click", x=1, y=1)
    assert hand_back(browsers, session.id)["handed_back"]


def test_unknown_screenshot_ends_wait_and_retains_compensation_until_confirmed(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    client.fail_cancel = True
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: (_ for _ in ()).throw(service_error("result_unknown")))
    with pytest.raises(StateConflict) as exc:
        browsers.screenshot(session.id)
    assert exc.value.code == "browser_result_unknown"
    result = login_requests.status(request["request_id"])
    assert result["reason"] == "browser_unavailable" and not result["handed_back"]
    assert session.cancel_pending and session.recovery_required
    shown = browsers.list_sessions()[0]
    assert shown["failure_code"] == "browser_result_unknown"
    assert shown["takeover_reason"] == "browser_unavailable"
    client.fail_cancel = False
    browsers.recover()
    assert not session.cancel_pending
    assert client.cancelled == [("run", {"environment_action": "retain", "timeout": 1.5, "expected_attempt": 1})]


@pytest.mark.parametrize("overrides", [
    {"project_id": "other"}, {"run_id": "other"}, {"attempt": 2},
    {"epoch": "other"}, {"human_account": "B"}, {"human_ticket": "other"},
    {"human_ticket": None}, {"human": False}, {"control": "idle"},
])
def test_reconcile_rejects_lost_identity_without_cancelling_successor(monkeypatch, rig, overrides):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: service_status(session, **overrides))
    result = browsers.reconcile(request["request_id"], run_id="run", attempt=1)
    assert result["reason"] == "browser_unavailable" and not result["pending"]
    assert session.recovery_required and not client.cancelled


def test_reconcile_unknown_and_transient_status_have_different_outcomes(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    calls = []

    def outage(*args, **kwargs):
        calls.append(kwargs)
        raise httpx.ConnectError("transient")

    monkeypatch.setattr(client, "browser_command", outage)
    assert browsers.reconcile(request["request_id"], run_id="run", attempt=1)["pending"]
    assert calls[0]["timeout"] == 1.5
    assert session.failure_code == "browser_transport_error" and not client.cancelled
    assert browsers.reconcile(request["request_id"], run_id="run", attempt=1)["pending"]
    assert len(calls) == 1  # Concurrent/rapid polls share the bounded probe cadence.
    session.next_probe_at = 0
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: service_status(session, uncertain=True))
    assert browsers.reconcile(request["request_id"], run_id="run", attempt=1)["reason"] == "browser_unavailable"
    assert not client.cancelled
    browsers.recover()
    assert client.cancelled[0][1]["expected_attempt"] == 1


def test_reconcile_checks_request_owner_before_any_probe(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: pytest.fail("unauthorized probe"))
    with pytest.raises(StateConflict):
        browsers.reconcile(request["request_id"], run_id="other", attempt=1)
    assert login_requests.status(request["request_id"])["pending"]


def test_dismiss_is_request_scoped_and_preserves_terminal_handoff(rig):
    browsers, client = rig
    first = browsers.ensure(None, "project", "run-a", 1)
    other = browsers.ensure(None, "project", "run-b", 1)
    request = takeover(browsers, first, "登录")
    other_request = takeover(browsers, other, "另一请求")
    result = browsers.dismiss(first.id)
    assert result["request_id"] == request["request_id"]
    assert result["reason"] == "operator_cancelled" and not result["handed_back"]
    assert login_requests.status(other_request["request_id"])["pending"]
    client.human = True
    completed = hand_back(browsers, other.id)
    dismissed = browsers.dismiss(other.id)
    assert {key: dismissed[key] for key in completed} == completed
    assert not dismissed["cleanup_pending"] and dismissed["failure_code"] == ""


def test_dismiss_of_already_lost_ticket_returns_authoritative_failure_metadata(rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    browsers._unavailable(session, "browser_not_holder", compensate=False)
    result = browsers.dismiss(session.id)
    assert result["status"] == "cancelled" and result["reason"] == "browser_unavailable"
    assert result["failure_code"] == "browser_not_holder" and result["recovery_required"]
    assert not result["handed_back"] and not result["cleanup_pending"]
    view = browsers.session_view(session.id)
    assert all(result[key] == view[key] for key in (
        "failure_code", "recovery_required", "cleanup_pending", "prepare_pending", "handback_pending",
    ))
    assert [call[2] for call in client.calls] == ["status", "takeover"]


def test_cancelled_before_late_activation_never_starts_takeover(rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = browsers.request_human(session, "登录")
    browsers.dismiss(session.id)
    browsers.recover()  # The empty-epoch cleanup has already finished.
    browsers.activate(session, request)
    assert not client.calls and not client.human and not session.human
    assert not session.activation_pending and not session.close_pending
    assert login_requests.status(request["request_id"])["reason"] == "operator_cancelled"


@pytest.mark.parametrize("terminal", ["operator_cancelled", "operator_no_account", "expired"])
def test_late_takeover_success_never_revives_terminal_request(monkeypatch, rig, terminal):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    clock = [1000.0]
    monkeypatch.setattr(login_requests.time, "time", lambda: clock[0])
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = browsers.request_human(session, "登录")
    entered, release = threading.Event(), threading.Event()
    original = client.browser_command

    def command(run, attempt, operation, **kwargs):
        result = original(run, attempt, operation, **kwargs)
        if operation == "takeover":
            entered.set()
            assert release.wait(2)
        return result

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=1) as pool:
        activating = pool.submit(browsers.activate, session, request)
        try:
            assert entered.wait(2)
            if terminal == "operator_cancelled":
                browsers.dismiss(session.id)
            elif terminal == "operator_no_account":
                login_requests.cancel(request["request_id"], run_id="run", attempt=1, reason=terminal)
                browsers.close(session.id)
            else:
                clock[0] = request["expires_at"] + 1
                assert login_requests.status(request["request_id"])["status"] == "expired"
            assert session.activation_pending and not session.human
            browsers.recover()
            assert client.human  # Recovery must not clear an in-flight claim.
            assert [call[2] for call in client.calls] == ["status", "takeover"]
        finally:
            release.set()
        activating.result(timeout=2)
    assert not session.human and session.close_pending and not session.activation_pending
    browsers.recover()
    result = login_requests.status(request["request_id"])
    assert result["status"] == ("expired" if terminal == "expired" else "cancelled")
    if terminal != "expired":
        assert result["reason"] == terminal
    assert not client.human and not session.human
    assert not browsers.session_view(session.id)["cleanup_pending"]
    assert not client.cancelled


def test_cancel_during_status_prevents_the_later_takeover_rpc(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = browsers.request_human(session, "登录")
    entered, release = threading.Event(), threading.Event()
    original = client.browser_command

    def command(run, attempt, operation, **kwargs):
        result = original(run, attempt, operation, **kwargs)
        if operation == "status":
            entered.set()
            assert release.wait(2)
        return result

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=1) as pool:
        activating = pool.submit(browsers.activate, session, request)
        try:
            assert entered.wait(2)
            assert browsers.dismiss(session.id)["cleanup_pending"]
            browsers.recover()
        finally:
            release.set()
        activating.result(timeout=2)
    assert [call[2] for call in client.calls] == ["status"]
    assert not session.human and not client.human and not session.close_pending


def test_cancelled_takeover_with_lost_reply_retains_compensation_and_operator_reason(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = browsers.request_human(session, "登录")
    entered, release = threading.Event(), threading.Event()
    original = client.browser_command

    def command(run, attempt, operation, **kwargs):
        result = original(run, attempt, operation, **kwargs)
        if operation == "takeover":
            entered.set()
            assert release.wait(2)
            raise httpx.ReadTimeout("takeover succeeded but reply was lost")
        return result

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=1) as pool:
        activating = pool.submit(browsers.activate, session, request)
        try:
            assert entered.wait(2)
            login_requests.cancel(request["request_id"], run_id="run", attempt=1, reason="operator_no_account")
            browsers.close(session.id)
        finally:
            release.set()
        with pytest.raises(DependencyUnavailable):
            activating.result(timeout=2)
    assert session.cancel_pending and not session.human
    assert login_requests.status(request["request_id"])["reason"] == "operator_no_account"
    assert not client.cancelled  # Compensation remains outside the callback.
    browsers.recover()
    assert not session.cancel_pending and not client.human and not session.human
    assert login_requests.status(request["request_id"])["reason"] == "operator_no_account"


def test_uncertain_input_transport_ends_request_instead_of_accepting_more_input(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    inputs = []

    def lost_input(*args, **kwargs):
        inputs.append(kwargs)
        raise httpx.ReadTimeout("input result unknown")

    monkeypatch.setattr(client, "browser_command", lost_input)
    with pytest.raises(DependencyUnavailable):
        browsers.human_action(session.id, "type", text="abc")
    result = login_requests.status(request["request_id"])
    assert result["reason"] == "browser_unavailable" and session.recovery_required
    with pytest.raises(StateConflict):
        browsers.human_action(session.id, "type", text="abc")
    assert len(inputs) == 1


@pytest.mark.parametrize("code", ["backend_unavailable", "service_closed"])
def test_service_failures_preserve_codes_and_end_unusable_requests(monkeypatch, rig, code):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: (_ for _ in ()).throw(service_error(code)))
    with pytest.raises(StateConflict) as exc:
        browsers.screenshot(session.id)
    assert exc.value.code == f"browser_{code}"
    assert login_requests.status(request["request_id"])["reason"] == "browser_unavailable"


def test_reconcile_does_not_confuse_handback_with_missing_ticket(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: service_status(
        session, control="handing_back", human=False, human_account=None, human_ticket=None,
    ))
    assert browsers.reconcile(request["request_id"], run_id="run", attempt=1)["pending"]
    assert session.failure_code == "browser_handback_pending" and not client.cancelled


def test_legacy_login_wait_without_session_never_probes_browser():
    request = login_requests.create("legacy", "need", run_id="run")
    try:
        browsers = ProjectBrowsers(lambda _: pytest.fail("legacy wait probed browser"))
        assert browsers.reconcile(request["request_id"], run_id="run", attempt=1)["pending"]
    finally:
        login_requests.discard(request["request_id"])


@pytest.mark.parametrize("status,detail,stopped", [
    (409, "cancellation attempt is stale", True),
    (409, "succeeded run cannot be cancelled", False),
    (422, "unsupported expected_attempt", False),
])
def test_compensation_cas_never_falls_back_to_unconditional_cancel(monkeypatch, rig, status, detail, stopped):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    calls = []

    def cancellation(run, reason, **kwargs):
        calls.append(kwargs)
        raise service_error(detail, status)

    monkeypatch.setattr(client, "cancel_run", cancellation)
    browsers._unavailable(session, "browser_result_unknown")
    assert not calls
    browsers.recover()
    assert session.cancel_pending is not stopped
    assert calls == [{"environment_action": "retain", "timeout": 1.5, "expected_attempt": 1}]


def test_client_serializes_optional_cancellation_cas_and_probe_timeout():
    config = DispatcherServerConfig("http://dispatcher.test", "service", "callback")
    calls = []

    def handle(request):
        calls.append(request)
        if request.url.path.endswith("/cancel"):
            assert json.loads(request.content)["expected_attempt"] == 3
            return httpx.Response(409, json={"detail": "cancellation attempt is stale"})
        assert request.extensions["timeout"]["read"] == 1.5
        assert "timeout" not in json.loads(request.content)
        return httpx.Response(200, json={"ok": True, "result": {"epoch": "x"}})

    with httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(handle)) as http:
        client = DispatcherClient(config, client=http)
        with pytest.raises(httpx.HTTPStatusError):
            client.cancel_run("run", "unknown", expected_attempt=3)
        client.browser_command("run", 3, "status", timeout=1.5)
    assert len(calls) == 2


def test_proactive_unknown_requires_recovery_without_cancelling_synthetic_run(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "project/login/synthetic", 1)
    request = takeover(browsers, session, "登录")
    session.proactive = True
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: (_ for _ in ()).throw(service_error("result_unknown")))
    with pytest.raises(StateConflict):
        browsers.screenshot(session.id)
    assert login_requests.status(request["request_id"])["reason"] == "browser_unavailable"
    assert session.recovery_required and not session.cancel_pending
    assert not client.cancelled


def test_parallel_wait_polls_share_one_service_probe(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    entered, proceed = threading.Event(), threading.Event()
    calls = []

    def command(*args, **kwargs):
        calls.append(kwargs)
        entered.set()
        assert proceed.wait(2)
        return service_status(session)

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(browsers.reconcile, request["request_id"], run_id="run", attempt=1)
        try:
            assert entered.wait(2)
            assert browsers.reconcile(request["request_id"], run_id="run", attempt=1)["pending"]
        finally:
            proceed.set()
        assert first.result(timeout=2)["pending"]
    assert len(calls) == 1


def test_inflight_screenshot_during_handback_does_not_cancel_success(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    screenshot_started, handing_back, screenshot_finished = (
        threading.Event(), threading.Event(), threading.Event()
    )
    original = client.browser_command

    def command(run, attempt, operation, **kwargs):
        if operation == "human":
            screenshot_started.set()
            assert handing_back.wait(2)
            raise service_error("human_control")
        if operation == "handback":
            handing_back.set()
            assert screenshot_finished.wait(2)
        return original(run, attempt, operation, **kwargs)

    def screenshot():
        try:
            with pytest.raises(StateConflict) as exc:
                browsers.screenshot(session.id)
            assert exc.value.code == "browser_handback_pending"
        finally:
            screenshot_finished.set()

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=2) as pool:
        image = pool.submit(screenshot)
        assert screenshot_started.wait(2)
        done = pool.submit(hand_back, browsers, session.id)
        image.result(timeout=2)
        assert done.result(timeout=2)["handed_back"]
    assert login_requests.status(request["request_id"])["status"] == "handed_back"
    assert not client.cancelled


@pytest.mark.parametrize("status,detail,code", [
    (409, "attempt capability is expired or revoked", "browser_not_holder"),
    (409, "browser attempt does not exist", "browser_not_holder"),
    (409, "browser attempt has already released control", "browser_not_holder"),
    (409, "browser control has not been acquired", "browser_not_holder"),
    (409, "browser Run is not owned by this client", "browser_not_holder"),
    (409, "browser control epoch is stale", "browser_stale_epoch"),
    (404, "run does not exist", "browser_not_holder"),
    (404, "attempt does not exist", "browser_not_holder"),
])
def test_dispatcher_confirmed_control_loss_ends_only_this_ticket(monkeypatch, rig, status, detail, code):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    successor = login_requests.create("other", "need", run_id="successor", attempt=2)
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: (_ for _ in ()).throw(service_error(detail, status)))
    try:
        result = browsers.reconcile(request["request_id"], run_id="run", attempt=1)
        assert result["reason"] == "browser_unavailable" and not result["pending"]
        assert session.failure_code == code and session.recovery_required
        assert login_requests.status(successor["request_id"])["pending"]
        assert not client.cancelled
    finally:
        login_requests.discard(successor["request_id"])


@pytest.mark.parametrize("status,detail", [
    (409, "an unfamiliar dispatcher conflict"), (404, "Not Found"),
])
def test_unknown_dispatcher_errors_do_not_claim_control_was_lost(monkeypatch, rig, status, detail):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    monkeypatch.setattr(client, "browser_command", lambda *a, **k: (_ for _ in ()).throw(service_error(detail, status)))
    assert browsers.reconcile(request["request_id"], run_id="run", attempt=1)["pending"]
    assert session.failure_code == "browser_conflict" and not session.recovery_required
    assert not client.cancelled


@pytest.mark.parametrize("recovery_required", [False, True])
def test_confirmed_close_clears_only_transient_failure_code(rig, recovery_required):
    browsers, _ = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    session.failure_code = "browser_transport_error"
    session.recovery_required = recovery_required
    assert browsers.dismiss(session.id)["reason"] == "operator_cancelled"
    browsers.recover()
    assert session.failure_code == "" and not session.recovery_required


def test_late_screenshot_error_cannot_rewrite_completed_handoff(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    entered, release = threading.Event(), threading.Event()
    original = client.browser_command

    def command(run, attempt, operation, **kwargs):
        if operation == "human":
            entered.set()
            assert release.wait(2)
            raise service_error("human_control")
        return original(run, attempt, operation, **kwargs)

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=1) as pool:
        image = pool.submit(browsers.screenshot, session.id)
        try:
            assert entered.wait(2)
            assert hand_back(browsers, session.id)["handed_back"]
        finally:
            release.set()
        with pytest.raises(StateConflict):
            image.result(timeout=2)
    assert login_requests.status(request["request_id"])["status"] == "handed_back"
    assert session.failure_code == "" and not session.recovery_required
    assert not session.cancel_pending


def test_status_snapshot_returning_during_done_does_not_cancel_handoff(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    status_entered, handback_entered, probe_done = (threading.Event() for _ in range(3))

    def command(run, attempt, operation, **kwargs):
        if operation == "status":
            status_entered.set()
            assert handback_entered.wait(2)
            return service_status(session, control="ai", human=False, human_account=None, human_ticket=None)
        handback_entered.set()
        assert probe_done.wait(2)
        return {"human": False}

    def probe():
        try:
            return browsers.reconcile(request["request_id"], run_id="run", attempt=1)
        finally:
            probe_done.set()

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=2) as pool:
        status = pool.submit(probe)
        assert status_entered.wait(2)
        done = pool.submit(hand_back, browsers, session.id)
        assert status.result(timeout=2)["pending"]
        assert done.result(timeout=2)["handed_back"]
    assert session.failure_code == "" and not client.cancelled


def test_dismiss_returns_and_wins_while_handback_rpc_is_still_running(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    entered, release = threading.Event(), threading.Event()

    def command(*args, **kwargs):
        entered.set()
        assert release.wait(2)
        return {"human": False}

    monkeypatch.setattr(client, "browser_command", command)
    with ThreadPoolExecutor(max_workers=2) as pool:
        done = pool.submit(hand_back, browsers, session.id)
        try:
            assert entered.wait(2)
            dismissed = pool.submit(browsers.dismiss, session.id).result(timeout=0.5)
            assert dismissed["reason"] == "operator_cancelled" and dismissed["cleanup_pending"]
            assert not done.done()
        finally:
            release.set()
        result = done.result(timeout=2)
    assert not result["handed_back"] and result["reason"] == "operator_cancelled"
    assert not session.close_pending


def test_ensure_cannot_lose_the_pending_compensation_generation(monkeypatch, rig):
    import threading
    from concurrent.futures import ThreadPoolExecutor, TimeoutError

    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    cancelled, release = threading.Event(), threading.Event()
    original = login_requests.cancel

    def cancel(*args, **kwargs):
        result = original(*args, **kwargs)
        cancelled.set()
        assert release.wait(2)
        return result

    monkeypatch.setattr(login_requests, "cancel", cancel)
    with ThreadPoolExecutor(max_workers=2) as pool:
        invalidated = pool.submit(browsers._unavailable, session, "browser_result_unknown")
        try:
            assert cancelled.wait(2)
            ensured = pool.submit(browsers.ensure, None, "project", "run", 1)
            with pytest.raises(TimeoutError):
                ensured.result(timeout=0.05)
        finally:
            release.set()
        invalidated.result(timeout=2)
        assert ensured.result(timeout=2) is session
    assert session.id in browsers._sessions and session.cancel_pending
    assert not client.cancelled
    browsers.recover()
    replacement = browsers.ensure(None, "project", "run", 1)
    assert replacement is not session and session.id in browsers._sessions
    assert browsers.ensure(None, "project", "run", 1) is replacement


def test_recover_rotates_past_four_permanent_failures(monkeypatch, rig):
    browsers, client = rig
    calls = []

    def cancel(run, reason, **kwargs):
        calls.append(run)
        if run != "run4":
            raise service_error("unsupported expected_attempt", 422)
        return SimpleNamespace(browser_released=True)

    monkeypatch.setattr(client, "cancel_run", cancel)
    for index in range(5):
        browsers.ensure(None, "project", f"run{index}", 1).work = Work.CANCEL
    browsers.recover()
    assert calls == ["run0", "run1", "run2", "run3"]
    browsers.recover()
    assert calls[4] == "run4"


def test_cancel_acceptance_retains_cleanup_until_release_is_confirmed(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    cancelled, polls = [], []
    monkeypatch.setattr(client, "cancel_run", lambda *a, **k: cancelled.append(k) or SimpleNamespace(browser_released=False))
    monkeypatch.setattr(client, "get_run", lambda *a, **k: polls.append(k) or SimpleNamespace(browser_released=len(polls) > 1))
    browsers._unavailable(session, "browser_result_unknown")
    browsers.recover()
    assert session.cancel_pending and session.cancel_sent
    assert browsers.ensure(None, "project", "run", 1) is session
    browsers.recover()
    assert session.cancel_pending
    browsers.recover()
    assert not session.cancel_pending and len(cancelled) == 1
    assert all(item["timeout"] == 1.5 for item in cancelled + polls)


def test_cancel_confirmation_observes_successor_without_cancelling_it(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    takeover(browsers, session, "登录")
    browsers._unavailable(session, "browser_result_unknown")
    session.cancel_sent = True
    monkeypatch.setattr(client, "cancel_run", lambda *a, **k: pytest.fail("must not cancel successor"))
    monkeypatch.setattr(client, "get_run", lambda *a, **k: SimpleNamespace(
        browser_released=False, attempts=[SimpleNamespace(attempt=1), SimpleNamespace(attempt=2)]
    ))
    browsers.recover()
    assert not session.cancel_pending and not session.close_pending


def test_handback_begin_between_shot_error_check_and_invalidation_still_wins(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    original_command, original_unavailable = client.browser_command, browsers._unavailable

    def command(run, attempt, operation, **kwargs):
        if operation == "human":
            raise service_error("human_control")
        return original_command(run, attempt, operation, **kwargs)

    def invalidate(current, code, **kwargs):
        browsers.begin_handback(current.id)
        return original_unavailable(current, code, **kwargs)

    monkeypatch.setattr(client, "browser_command", command)
    monkeypatch.setattr(browsers, "_unavailable", invalidate)
    with pytest.raises(StateConflict) as exc:
        browsers.screenshot(session.id)
    assert exc.value.code == "browser_handback_pending"
    assert login_requests.status(request["request_id"])["pending"]
    assert hand_back(browsers, session.id)["handed_back"]


def test_cached_handback_receipt_waits_for_business_aware_finalization(monkeypatch, rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run", 1)
    request = takeover(browsers, session, "登录")
    browsers.begin_handback(session.id)
    # A failing business finalizer keeps the confirmed receipt for the next pass.
    browsers.handback_finalizer = lambda *args: (_ for _ in ()).throw(LookupError("project unavailable"))
    browsers.recover()
    assert session.handback_receipt is not None
    assert login_requests.status(request["request_id"])["pending"]
    browsers.recover()
    assert login_requests.status(request["request_id"])["pending"]

    def finish(current, receipt):
        login_requests.cancel(current.request_id, run_id=current.run_id, attempt=current.attempt, reason="operator_no_account")
        return browsers.finish_handback(current, receipt)

    browsers.handback_finalizer = finish
    browsers.recover()
    result = login_requests.status(request["request_id"])
    assert result["reason"] == "operator_no_account" and not result["handed_back"]
    assert [c[2] for c in client.calls].count("handback") == 1


def test_lost_prepare_reply_retains_original_ticket_payload_and_link():
    client = PreparedClient()
    browsers = ProjectBrowsers(lambda _: client)
    first = browsers.prepare(None, "project", "A", {"profile": "original"}, "https://app.test/login")
    session = browsers.get_session(first["session_id"])
    try:
        assert first["prepare_pending"] and not first["human"]
        assert browsers.session_view(session.id)["takeover_status"] == "pending"
        second = browsers.prepare(None, "project", "A", {"profile": "changed"}, "https://app.test/different")
        assert second["session_id"] == first["session_id"]
        assert second["human"] and not second["prepare_pending"]
        assert client.preparations[0][0] == client.preparations[1][0]
        assert len(browsers.list_sessions()) == 1
    finally:
        login_requests.discard(session.request_id)


def test_background_recover_confirms_prepare_without_open_page():
    client = PreparedClient()
    browsers = ProjectBrowsers(lambda _: client)
    created = browsers.prepare(None, "project", "A", {}, "https://app.test/login")
    session = browsers.get_session(created["session_id"])
    try:
        browsers.recover()
        assert session.human and not session.prepare_pending
        assert client.preparations[1][1] == 1.5
        browsers.recover()
        assert client.calls[-1][2] == "status"
        assert client.calls[-1][3]["arguments"] == {"account": "A", "ticket": session.request_id}
        assert client.calls[-1][3]["timeout"] == 1.5
    finally:
        login_requests.discard(session.request_id)


def test_background_probe_detects_unusable_proactive_browser_without_cancelling_run(monkeypatch):
    client = PreparedClient()
    client.lose_prepare_reply = False
    browsers = ProjectBrowsers(lambda _: client)
    created = browsers.prepare(None, "project", "A", {}, "https://app.test/login")
    session = browsers.get_session(created["session_id"])
    try:
        client.prepared["uncertain"] = True
        browsers.recover()
        assert login_requests.status(session.request_id)["reason"] == "browser_unavailable"
        assert session.close_pending and not session.cancel_pending
        monkeypatch.setattr(client, "browser_command", lambda *a, **k: (_ for _ in ()).throw(service_error("not_holder")))
        browsers.recover()
        assert not session.close_pending and not client.cancelled
    finally:
        login_requests.discard(session.request_id)


def test_dismiss_unconfirmed_prepare_recovers_original_receipt_then_exact_handback():
    client = PreparedClient()
    browsers = ProjectBrowsers(lambda _: client)
    created = browsers.prepare(None, "project", "A", {}, "https://app.test/login")
    session = browsers.get_session(created["session_id"])
    try:
        result = browsers.dismiss(session.id)
        assert result["cleanup_pending"] and result["reason"] == "operator_cancelled"
        assert not session.epoch and len(client.preparations) == 1
        browsers.recover()
        assert session.epoch and session.close_pending and not session.human
        browsers.recover()
        assert not session.close_pending and not session.prepare_pending
        call = client.calls[-1]
        assert call[2] == "handback" and call[0] == session.holder_run
        assert call[3]["arguments"] == {"account": "A", "ticket": session.request_id}
        assert client.preparations[0][0] == client.preparations[1][0]
        assert not client.cancelled
        assert login_requests.status(session.request_id)["status"] == "cancelled"
    finally:
        login_requests.discard(session.request_id)


def test_cancelled_before_first_prepare_rpc_never_claims_browser():
    client = PreparedClient()
    browsers = ProjectBrowsers(lambda _: client)
    session = browsers.begin_prepare(None, "project", "A", {}, "https://app.test/login")
    try:
        assert not client.preparations
        assert browsers.dismiss(session.id)["cleanup_pending"]
        result = browsers.prepare_rpc(session)
        assert not result["human"] and not result["prepare_pending"]
        assert not client.preparations and not client.calls
        assert not browsers.session_view(session.id)["cleanup_pending"]
    finally:
        login_requests.discard(session.request_id)


def test_proactive_status_uses_project_http_route_and_original_ticket():
    config = DispatcherServerConfig("http://dispatcher.test", "service", "callback")
    receipts, operations = {}, []

    def handle(request):
        body = json.loads(request.content)
        if request.url.path.endswith("/prepare"):
            receipts.update({
                "project_id": "project", "run_id": f"project/login/{body['ticket']}",
                "attempt": 1, "epoch": "prepared-epoch", "human": True, "control": "human",
                "human_account": "A", "human_ticket": body["ticket"],
            })
        else:
            assert request.url.path == f"/v1/projects/project/browser/input/{receipts['run_id']}"
            assert body["arguments"] == {"account": "A", "ticket": receipts["human_ticket"]}
            assert body["epoch"] == receipts["epoch"] and body["attempt"] == 1
            assert request.extensions["timeout"]["read"] == 1.5
            operations.append(body["operation"])
        return httpx.Response(200, json={"ok": True, "result": receipts})

    with httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(handle)) as http:
        browsers = ProjectBrowsers(lambda value: DispatcherClient(value, client=http))
        created = browsers.prepare(config, "project", "A", {}, "https://app.test/login")
        session = browsers.get_session(created["session_id"])
        try:
            browsers.recover()
            assert operations == ["status"]
            assert not session.failure_code and session.human
        finally:
            login_requests.discard(session.request_id)



@pytest.mark.parametrize("extra", [
    {"challenge": "sms"},
    {"challenge": "email"},
    {"challenge": "manual", "code_selector": "#otp"},
    {"challenge": "captcha"},
])
def test_verification_code_shortcut_is_not_accepted(extra):
    """Codes are entered by the operator inside takeover; there is no quick-fill path."""
    with pytest.raises(ValidationError):
        ProjectLoginArguments.model_validate({"action": "request_credential", **extra})


def test_shared_tool_has_no_export_or_open_sop():
    schema = ProjectLoginArguments.model_json_schema()
    assert set(schema["properties"]["action"]["enum"]) == {"request_credential", "account"}
    assert set(schema["properties"]) == {"action", "text", "account", "site"}
    assert schema["properties"]["account"]["default"] == "A"
    assert schema["properties"]["account"]["enum"] == ["A", "B"]
    assert tool_spec()["name"] == "browser_login"



def test_receipt_rollback_never_takes_over_and_does_not_break_session_listing(rig):
    from cyber_agent.scenarios.investigation.dast.project_browser import (
        _publish_request,
    )
    from cyber_agent.scenarios.investigation.live_tools import (
        committed_effects,
        rollback_effects,
    )

    browsers, client = rig
    session = browsers.ensure(None, "project", "run-a", 1)
    with pytest.raises(RuntimeError), committed_effects(), rollback_effects():
        request = browsers.request_human(session, "登录")
        _publish_request(
            request,
            login_requests,
            before_activate=lambda: browsers.activate(session, request),
        )
        assert client.calls == []
        raise RuntimeError("fixture transaction rollback")
    assert client.calls == []
    assert session.request_id is None
    assert browsers.list_sessions()[0]["takeover_status"] is None



def test_remote_takeover_occurs_only_after_commit(rig):
    from cyber_agent.scenarios.investigation.dast.project_browser import (
        _publish_request,
    )
    from cyber_agent.scenarios.investigation.live_tools import (
        committed_effects,
        rollback_effects,
    )

    browsers, client = rig
    session = browsers.ensure(None, "project", "run-a", 1)
    with committed_effects(), rollback_effects():
        request = browsers.request_human(session, "登录")
        _publish_request(
            request,
            login_requests,
            before_activate=lambda: browsers.activate(session, request),
        )
        assert client.calls == []
    assert [call[2] for call in client.calls] == ["status", "takeover"]
    assert session.human



def test_dispatcher_http_client_drives_takeover_and_handback():
    config = DispatcherServerConfig(
        "http://dispatcher.test", "service", "callback", namespace="fixture"
    )
    calls = []

    def handle(request):
        assert request.url.path == "/v1/runs/p/g/execute/i1/browser"
        assert request.headers["X-Dispatcher-Namespace"] == "fixture"
        body = json.loads(request.content)
        assert body["attempt"] == 2
        calls.append(body)
        if body["operation"] == "status":
            return httpx.Response(200, json={"ok": True, "result": {"epoch": "page-epoch"}})
        assert body["epoch"] == "page-epoch" and body["request_id"]
        return httpx.Response(200, json={"ok": True, "result": {"image": "frame"}})

    with httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(handle)) as http:
        browsers = ProjectBrowsers(lambda value: DispatcherClient(value, client=http))
        session = browsers.ensure(config, "p", "p/g/execute/i1", 2)
        try:
            takeover(browsers, session, "登录当前页面")
            assert browsers.screenshot(session.id) == {"image": "frame"}
            assert hand_back(browsers, session.id)["handed_back"]
            assert [call["operation"] for call in calls] == ["status", "takeover", "human", "handback"]
            assert calls[2]["arguments"] == {"action": "screenshot"}
        finally:
            if session.request_id:
                login_requests.discard(session.request_id)



def test_dispatcher_http_cancel_honors_takeover_compensation_timeout():
    config = DispatcherServerConfig("http://dispatcher.test", "service", "callback")
    calls = []

    def handle(request):
        calls.append(request)
        assert request.url.path == "/v1/runs/p/g/execute/i1/cancel"
        assert request.extensions["timeout"]["read"] == 5
        assert json.loads(request.content) == {"reason": "uncertain takeover", "environment_action": "retain"}
        return httpx.Response(503)

    with httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(handle)) as http:
        client = DispatcherClient(config, client=http)
        with pytest.raises(httpx.HTTPStatusError):
            client.cancel_run("p/g/execute/i1", "uncertain takeover", environment_action="retain", timeout=5)
    assert len(calls) == 1



@pytest.mark.parametrize("payload", [None, {"ok": False}, {"ok": True}, {"ok": True, "result": None}])
def test_dispatcher_browser_rejects_invalid_receipts(payload):
    config = DispatcherServerConfig("http://dispatcher.test", "service", "callback")
    with httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(lambda _: httpx.Response(200, json=payload))) as http:
        client = DispatcherClient(config, client=http)
        with pytest.raises(RuntimeError, match="invalid browser response"):
            client.browser_command("p/g/execute/i1", 1, "status")



def test_uncertain_takeover_cancels_only_that_run_and_retries_failed_compensation(rig):
    browsers, client = rig
    session = browsers.ensure(None, "project", "run-a", 1)
    request = browsers.request_human(session, "登录")
    client.fail_takeover = client.fail_cancel = True
    with pytest.raises(DependencyUnavailable):
        browsers.activate(session, request)
    assert session.cancel_pending and client.human
    client.fail_cancel = False
    browsers.recover()
    assert not session.cancel_pending and not client.human
    assert client.cancelled == [
        ("run-a", {"environment_action": "retain", "timeout": 1.5, "expected_attempt": 1})
    ]
    assert login_requests.status(request["request_id"])["status"] == "cancelled"
    assert [call[2] for call in client.calls] == ["status", "takeover"]



def step(identity="i1", requires=True, **changes):
    return {
        "id": identity, "goal_id": "g1", "requires_browser": requires,
        "concluded_at": None, "claimed_run_id": None, "worker": None,
        "execution_json": {}, "priority": 5, "description": "inspect a fixture",
        **changes,
    }



def run(identity="r1", work_ref="i1", status="running", access="project", **context):
    return SimpleNamespace(
        run_id=identity, work_ref=work_ref, status=status, task_kind="execute",
        context={"goal_id": "g1", "segment": 0, **context},
        llm_model_id="m1",
        spec=SimpleNamespace(
            execution=ExecutionPolicy(browser_access=access), llm_model_id="m1", resume_session_from=None,
        ),
    )



@pytest.mark.parametrize("value", ["true", "false", 0, 1, [], {}])
def test_browser_flags_reject_coercion(value):
    with pytest.raises(ValidationError):
        tools.StepDraft(from_facts=["origin"], description="task", requires_browser=value)
    with pytest.raises(ValidationError):
        tools.ResumeStepsArguments(intent_ids=["i1"], reason="retry", requires_browser=value)
    with pytest.raises(ValidationError):
        SaveCheckpointArguments(summary="need browser", needs_browser=value)



def test_new_model_schema_requires_boolean_but_old_parser_keeps_null():
    value = {"from_facts": ["origin"], "title": "task", "description": "task"}
    assert tools.StepDraft.model_validate(value).requires_browser is None
    binding = binding_stub(result_models=RESULT_MODELS, project_type=ProjectType.DAST)
    schema = next(t["input_schema"] for t in tools.specs("decide", binding) if t["name"] == "add_steps")
    validator = jsonschema.Draft202012Validator(schema)
    assert list(validator.iter_errors({"steps": [value]}))
    for flag in (None, "false", 0):
        assert list(validator.iter_errors({"steps": [{**value, "requires_browser": flag}]}))
    for flag in (True, False):
        assert not list(validator.iter_errors({"steps": [{**value, "requires_browser": flag}]}))
    assert SaveCheckpointArguments(summary="old checkpoint").needs_browser is False



def test_checkpoint_browser_handback_only_where_project_browser_exists():
    def checkpoint(capabilities):
        browser = "project_browser" in capabilities
        specs = fgs_results.tool_specs("execute", RESULT_MODELS, browser=browser)
        return next(t for t in specs if t["name"] == "save_checkpoint")

    dast_capabilities = CAPABILITIES[ProjectType.DAST]
    dast = checkpoint(dast_capabilities)["input_schema"]["properties"]["needs_browser"]
    assert dast["type"] == "boolean"
    assert "项目浏览器" in dast["description"]
    # A project type without the project browser gets no handback flag.
    browserless = checkpoint(tuple(c for c in dast_capabilities if c != "project_browser"))
    assert "needs_browser" not in browserless["input_schema"]["properties"]
    assert "项目浏览器" not in browserless["description"]
    # Frozen Runs may still send the flag; the parser keeps accepting it.
    assert SaveCheckpointArguments(summary="old", needs_browser=True).needs_browser



def test_create_rejects_browser_mode_and_requires_browser_runtime():
    # Every project uses the project-shared browser; there is no mode to choose.
    with pytest.raises(ValueError):
        CreateDastProject(
            project_type="dast", entry_url="https://fixture.invalid", browser_mode="legacy"
        )
    with pytest.raises(repo.SolvingConflict, match="configure"):
        DastBinding().create_project(None, SimpleNamespace(id="p"), {
            "project_type": "dast", "entry_url": "https://fixture.invalid",
        })



@pytest.mark.parametrize("kind", ["decide", "execute_conclude"])
def test_only_browser_execute_has_server_login_tool(kind):
    binding = DastBinding()
    assert "browser_login" not in {x["name"] for x in tool_specs(kind, binding, browser_access="none")}
    assert "browser_login" not in {x["name"] for x in tool_specs(kind, binding, browser_access="project")}
    assert policy.access_for(kind, step()) == "none"



def test_execute_permissions_without_browser_access():
    binding = DastBinding()
    # Runs without browser access get no login tool.
    assert "browser_login" not in {x["name"] for x in tool_specs("execute", binding)}
    shared = tool_specs("execute", binding, browser_access="project")
    login = next(x for x in shared if x["name"] == "browser_login")
    assert set(login["input_schema"]["properties"]["action"]["enum"]) == {"request_credential", "account"}
    assert "scope" not in login["input_schema"]["properties"]
    assert "browser_login" not in {x["name"] for x in tool_specs("execute", binding, browser_access="none")}
    assert policy.access_for("execute", step(requires=False)) == "none"
    assert policy.access_for("execute", step(requires=None)) == "project"



@pytest.mark.parametrize("status", ["queued", "running", "retry_wait", "create_error", "result_committing"])
def test_active_browser_holder_blocks_even_with_release_ack(status):
    holder = run(status=status, browser_release_pending=False, goal_id="old")
    assert policy.browser_holders(
        [holder], [step(goal_id="old", concluded_at="closed")], active_goal_id="g1",
    ) == {"r1"}



def test_terminal_holder_requires_positive_ack_and_checkpoint_drops_logical_hold():
    holder = run(status="succeeded")
    assert policy.browser_holders([holder], [step(concluded_at="closed")], active_goal_id="g1") == {"r1"}
    holder.context["browser_release_pending"] = False
    assert not policy.browser_holders([holder], [step(concluded_at="closed")], active_goal_id="g1")
    assert policy.browser_holders([holder], [step()], active_goal_id="g1") == {"r1"}
    assert not policy.browser_holders([holder], [step(execution_json={"awaiting_replan": True})], active_goal_id="g1")
    holder.context["browser_release_pending"] = True
    assert policy.browser_holders([holder], [step(execution_json={"awaiting_replan": True})], active_goal_id="g1") == {"r1"}



def test_conclude_old_goal_and_legacy_unknown_are_conservative():
    conclude = run(access="none", goal_id="old")
    conclude.task_kind = "execute_conclude"
    assert policy.browser_holders([conclude], [step()], active_goal_id="g1") == {"r1"}
    legacy = run(access=None, work_ref="missing", goal_id="old")
    assert policy.browser_holders([legacy], [], active_goal_id="g1") == {"r1"}
    non_browser = run(access="none", browser_release_pending=True)
    assert not policy.browser_holders([non_browser], [step(requires=False)], active_goal_id="g1")



def as_state(full):
    from cyber_agent.core.runs.repository import RunState

    return RunState(
        run_id=full.run_id, task_kind=full.task_kind, work_ref=full.work_ref,
        status=full.status, context=full.context, llm_model_id=full.spec.llm_model_id,
        browser_access=full.spec.execution.browser_access,
    )


@pytest.mark.parametrize("access", ["project", "none", None])
@pytest.mark.parametrize("status", ["running", "succeeded"])
@pytest.mark.parametrize("ack", [None, False, True])
def test_state_columns_hold_the_browser_like_full_runs(access, status, ack):
    """Project detail reads RunState columns instead of whole RunSpecs."""
    context = {} if ack is None else {"browser_release_pending": ack}
    full = run(status=status, access=access, **context)
    for steps in ([step()], [step(requires=False)], []):
        assert policy.browser_holders(
            [as_state(full)], steps, active_goal_id="g1",
        ) == policy.browser_holders([full], steps, active_goal_id="g1")


@pytest.mark.parametrize("status", ["succeeded", "yielded"])
def test_only_active_goal_keeps_a_released_logical_conclude_hold(status):
    holder = run(status=status, goal_id="old", browser_release_pending=False)
    unfinished = step(goal_id="old")
    # Goal replacement clears claims, but leaves the old Step unconcluded.
    assert not policy.browser_holders([holder], [unfinished], active_goal_id="g1")
    assert not policy.browser_holders([holder], [unfinished], active_goal_id=None)
    assert policy.browser_holders([holder], [unfinished], active_goal_id="old") == {"r1"}
    holder.context["browser_release_pending"] = True
    assert policy.browser_holders([holder], [unfinished], active_goal_id="g1") == {"r1"}



def runtime(profile="old"):
    return RuntimeSpec(kind="docker", profile=profile, environment_key="cyber-agent/project-a")



def test_runtime_pin_is_required_and_scoped_to_the_project():
    old = runtime()
    assert policy.pinned_runtime("project-a", {"runtime_spec_json": old.model_dump(mode="json")}) == old
    with pytest.raises(repo.SolvingConflict, match="no runtime pin"):
        policy.pinned_runtime("project-a", {})
    with pytest.raises(repo.SolvingConflict, match="another project"):
        policy.pinned_runtime("project-b", {"runtime_spec_json": old.model_dump(mode="json")})



def admission(monkeypatch, candidates, *, history=()):
    state = {
        "phase": "solving", "active_goal_id": "g1",
        "next_reason_at": None, "reason_checkpoint_revision": 1, "frontier_revision": 1,
    }
    project = SimpleNamespace(id="project-a", status=ProjectStatus.ACTIVE)
    monkeypatch.setattr(scheduler.repo, "scope", lambda *a, **kw: (project, state))
    monkeypatch.setattr(scheduler.repo, "rows", lambda *a, **kw: candidates)
    monkeypatch.setattr(scheduler, "list_runs", lambda *a: list(history))
    monkeypatch.setattr(scheduler, "load_settings", lambda *a: SimpleNamespace(
        agent_runtime=SimpleNamespace(min_reason_interval_seconds=15),
    ))
    monkeypatch.setattr(scheduler.graph, "claimable_steps", lambda *a, **kw: [
        x for x in candidates
        if x.get("goal_id") in {None, state["active_goal_id"]}
        and not x.get("claimed_run_id") and not x.get("concluded_at")
    ])
    claims = []

    def draft(conn, project, state, runs, kind, intent, **kwargs):
        return SimpleNamespace(
            work_ref=intent["id"], context={},
            spec=SimpleNamespace(correlation=SimpleNamespace(task_kind=kind)),
        )

    scenario = SimpleNamespace(
        binding=binding_stub(),
        config=SimpleNamespace(max_scenario_attempts=3),
        expire_project=lambda *a: False,
        project_limit=lambda *a: 5, draft_run=draft,
        claim_draft=lambda conn, project, draft: claims.append(draft),
    )
    selected = scheduler.reconcile(scenario, None, project, 4)
    assert selected == claims
    return [(x.spec.correlation.task_kind, x.work_ref) for x in selected]



def test_same_batch_reserves_one_browser_and_keeps_non_browser(monkeypatch):
    assert admission(monkeypatch, [step("b1"), step("b2"), step("n1", False)]) == [
        ("execute", "b1"), ("execute", "n1"),
    ]



def test_cross_goal_pending_release_does_not_block_non_browser(monkeypatch):
    holder = run(work_ref="old", status="cancelled", goal_id="g-old")
    candidates = [step("b1"), step("n1", False)]
    assert admission(monkeypatch, candidates, history=[holder]) == [("execute", "n1")]
    holder.context["browser_release_pending"] = False
    assert admission(monkeypatch, candidates, history=[holder]) == [("execute", "b1"), ("execute", "n1")]



@pytest.mark.parametrize("status", ["succeeded", "yielded"])
def test_released_old_goal_step_cannot_starve_new_goal_admission(monkeypatch, status):
    holder = run(work_ref="old", status=status, goal_id="g-old", browser_release_pending=False)
    candidates = [step("old", goal_id="g-old"), step("b1"), step("n1", False)]
    assert admission(monkeypatch, candidates, history=[holder]) == [
        ("execute", "b1"), ("execute", "n1"),
    ]
    holder.context["browser_release_pending"] = True
    assert admission(monkeypatch, candidates, history=[holder]) == [("execute", "n1")]



def test_conclude_handoff_retains_logical_browser_slot(monkeypatch):
    holder = run(status="yielded", browser_release_pending=False)
    candidates = [step("i1", claimed_run_id="r1"), step("b2"), step("n1", False)]
    assert admission(monkeypatch, candidates, history=[holder]) == [
        ("execute_conclude", "i1"), ("execute", "n1"),
    ]



def test_new_project_pins_complete_runtime_at_creation(monkeypatch):
    from sqlalchemy import (
        Column,
        Integer,
        MetaData,
        Table,
        create_engine,
        insert,
        select,
    )

    from cyber_agent.persistence import tables
    from cyber_agent.scenarios.investigation.dast import adapter

    metadata = MetaData()
    for source in (
        tables.investigation_projects,
        tables.investigation_dast_entries,
        tables.login_profiles,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(Column(column.name, kind, primary_key=column.primary_key, nullable=True))
        Table(source.name, metadata, *columns)
    engine = create_engine("sqlite://")
    metadata.create_all(engine)
    monkeypatch.setattr(adapter.repo, "create_project", lambda *a, **kw: None)
    monkeypatch.setattr(adapter, "stage_models", lambda *a, **kw: ["m1"])
    config = SimpleNamespace(runtime_kind="docker", runtime_profile="legacy-runtime")
    binding = DastBinding(runtime_config=config, browser_runtime_profile="service-candidate")
    project = SimpleNamespace(id="proj_" + "a" * 32)
    try:
        with engine.begin() as conn:
            conn.execute(insert(tables.investigation_projects).values(project_id=project.id))
            binding.create_project(conn, project, {
                "project_type": "dast", "entry_url": "https://fixture.invalid",
                "workspace_url": "https://materials.invalid/archive.tgz",
            })
            state = dict(conn.execute(select(tables.investigation_projects)).mappings().one())
            frozen = RuntimeSpec.model_validate(state["runtime_spec_json"])
            assert frozen.profile == "service-candidate"
            assert frozen.environment_key == f"cyber-agent/{project.id}"
            assert str(frozen.workspace.source_url) == "https://materials.invalid/archive.tgz"
            config.runtime_profile = "changed-global-default"
            assert policy.pinned_runtime(project.id, state) == frozen
    finally:
        engine.dispose()



def test_schema_carries_the_project_browser_columns():
    from pathlib import Path

    from cyber_agent.persistence import tables
    from tests.schema_contract import PROJECT_BROWSER_COLUMNS

    for table, names in PROJECT_BROWSER_COLUMNS.items():
        assert names <= set(tables.metadata.tables[table].c.keys())
    assert Path("sql/mysql_schema.sql").read_text() == tables.render_schema()



@pytest.mark.parametrize("account", ["A", "B"])
def test_request_human_pushes_login_cards(monkeypatch, rig, account):
    browsers, _client = rig
    clock = [1000.0]
    monkeypatch.setattr(login_requests.time, "time", lambda: clock[0])
    pushed = []
    monkeypatch.setattr(
        "cyber_agent.core.project_browser.notify_login_request",
        lambda status, **kwargs: pushed.append((status, kwargs)),
    )
    session = browsers.ensure(None, "proj_x", "proj_x/g/execute/i111", 1, account)

    browsers.request_human(session, "登录 OneID")
    assert pushed == [
        (
            "pending",
            {
                "project_id": "proj_x",
                "run_id": "proj_x/g/execute/i111",
                "reason": "登录 OneID",
                "account": account,
                "session_id": session.id,
                "expires_at": 1000.0 + login_requests.HUMAN_WAIT_SECONDS,
            },
        )
    ]
    # A repeat ask for the same takeover is idempotent and stays silent.
    assert browsers.request_human(session, "再登录一次")["created"] is False
    assert len(pushed) == 1

    clock[0] += login_requests.HUMAN_WAIT_SECONDS
    login_requests.reap_expired()
    assert pushed[-1][0] == "expired"
    assert pushed[-1][1]["project_id"] == "proj_x"
    assert pushed[-1][1]["account"] == account

def test_legacy_worker_rejects_b_without_taking_over_or_cancelling_a(rig):
    browsers, client = rig
    a = browsers.ensure(None, "project", "run", 1)
    b = browsers.ensure(None, "project", "run", 1, "B")
    assert b.id != a.id
    request = browsers.request_human(b, "登录 B")
    with pytest.raises(StateConflict, match="尚未升级"):
        browsers.activate(b, request)
    assert [call[2] for call in client.calls] == ["status"]
    assert not client.cancelled
    assert login_requests.status(request["request_id"])["status"] == "cancelled"
    assert takeover(browsers, a, "登录 A")["pending"]


def test_preparation_never_preempts_a_browser_the_ai_holds():
    class Busy(Client):
        def prepare_browser(self, project_id, **arguments):
            request = httpx.Request("POST", "http://dispatcher/prepare")
            response = httpx.Response(409, json={"detail": "browser_busy"}, request=request)
            raise httpx.HTTPStatusError("busy", request=request, response=response)

    browsers = ProjectBrowsers(lambda _config: Busy())
    with pytest.raises(StateConflict, match="AI 正在使用浏览器"):
        browsers.prepare(None, "project", "A", {}, "https://app.test/")
    # Preserve the rejected link as a truthful terminal record.
    assert browsers.list_sessions()[0]["takeover_status"] == "cancelled"
    assert not browsers.list_sessions()[0]["prepare_pending"]


def test_work_keeps_the_highest_obligation_until_it_resolves():
    from cyber_agent.core.project_browser import Session

    session = Session("pb-x", "project", "run", 1, "", None)
    assert not session.busy and not session.cleanup_pending
    session.require(Work.HANDBACK)
    assert session.busy and not session.cleanup_pending
    session.require(Work.CLOSE)
    session.require(Work.HANDBACK)  # A lower request never downgrades the obligation.
    assert session.close_pending and session.cleanup_pending
    session.require(Work.CANCEL)
    session.resolve(Work.CLOSE, Work.HANDBACK)  # finish_handback leaves Run cancellation owed.
    assert session.cancel_pending
    session.resolve(Work.CANCEL)
    assert session.work is None
    session.activation_pending = True
    assert session.busy and session.cleanup_pending


def test_unavailable_without_compensation_leaves_no_close_from_the_cancel_callback():
    browsers = ProjectBrowsers(lambda _: None)
    session = browsers.ensure(None, "project", "run-lost", 1)
    request = browsers.request_human(session, "login")
    login_requests.activate(request["request_id"])
    try:
        browsers._unavailable(session, "browser_not_holder", compensate=False)
        assert login_requests.status(session.request_id)["status"] == "cancelled"
        assert session.work is None and session.recovery_required
    finally:
        login_requests.discard(session.request_id)
