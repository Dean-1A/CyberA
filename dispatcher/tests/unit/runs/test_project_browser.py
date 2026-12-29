import json
from dataclasses import replace

import pytest
from sqlalchemy import select

from agent_dispatcher.api.routes.browser import BrowserCall
from agent_dispatcher.persistence import agent_run_attempts
from agent_dispatcher.runs.browser import BrowserService
from agent_dispatcher.runs.rows import (
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherStateError,
)
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.base import EnvironmentHandle


class Runtime:
    def __init__(self):
        self.environment = EnvironmentHandle(
            "env-browser", "container-fixture", "active", {}
        )
        self.commands = []
        self.holder = None
        self.fail_release = False
        self.after_call = None

    def handle(self, environment_id):
        assert environment_id == self.environment.id
        return self.environment

    def browser_request(self, environment, command):
        assert environment == self.environment
        self.commands.append(command)
        identity = (command["run_id"], command["attempt"])
        operation = command["operation"]
        if operation == "claim":
            if self.holder and self.holder != identity:
                return {"ok": False, "error": {"code": "browser_busy"}}
            self.holder = identity
            result = {"epoch": "epoch-fixture", "session_id": "page-fixture"}
        elif operation == "release":
            if self.fail_release:
                raise ConnectionError("simulated unavailable browser service")
            if self.holder == identity:
                self.holder = None
            result = {"released": True}
        else:
            assert self.holder == identity
            assert command["epoch"] == "epoch-fixture"
            if self.after_call:
                self.after_call()
            result = {"session_id": "page-fixture", "human": operation == "takeover"}
        return {"ok": True, "result": result}


@pytest.fixture
def browser_rig(database, config, run_spec):
    profile = config.runtime_profiles[run_spec.runtime.profile]
    profile.env["CYBER_AGENT_BROWSER_SERVICE"] = "1"
    profile.options["browser_state_volume"] = True
    service = RunService(database, config)
    spec = run_spec.model_copy(
        update={
            "correlation": run_spec.correlation.model_copy(
                update={"task_kind": "execute"}
            ),
            "execution": run_spec.execution.model_copy(
                update={"browser_access": "project"}
            ),
        }
    )
    service.create(spec, client_id="cyber-agent")
    claimed = service.claim_next("fixture")
    assert claimed and claimed.tool_token
    runtime = Runtime()
    service.remember_environment(claimed, environment_id=runtime.environment.id)
    browser = BrowserService(service, runtime)
    return service, claimed, runtime, browser


def call(**kwargs):
    return BrowserCall(
        attempt=1,
        operation="call",
        epoch="epoch-fixture",
        request_id="call-one",
        arguments={"tool": "browser"},
        **kwargs,
    )


def test_acquire_call_and_release_keep_project_environment(browser_rig):
    service, claimed, runtime, browser = browser_rig
    receipt = browser.acquire(claimed, runtime.environment)
    assert receipt["session_id"] == "page-fixture"
    assert service.get(claimed.run_id).browser_released is False
    browser.invoke_worker(claimed.run_id, call(), claimed.tool_token)
    browser.release(claimed.run_id, claimed.attempt)
    assert service.get(claimed.run_id).browser_released is True
    assert runtime.environment.state == "active"
    browser.release(claimed.run_id, claimed.attempt)
    assert [c["operation"] for c in runtime.commands] == ["claim", "call", "release"]


def test_failed_release_remains_durable_until_recovery(browser_rig):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    service.cancel(
        claimed.run_id,
        client_id="cyber-agent",
        reason="fixture",
        environment_action="retain",
    )
    runtime.fail_release = True
    with pytest.raises(ConnectionError):
        browser.release(claimed.run_id, claimed.attempt)
    assert service.get(claimed.run_id).browser_released is False
    runtime.fail_release = False
    BrowserService(service, runtime).recover()
    assert service.get(claimed.run_id).browser_released is True


def test_lost_claim_reply_can_release_without_epoch(browser_rig):
    service, claimed, runtime, browser = browser_rig
    original = runtime.browser_request

    def lost_reply(environment, command):
        result = original(environment, command)
        if command["operation"] == "claim":
            raise ConnectionError("lost reply")
        return result

    runtime.browser_request = lost_reply
    with pytest.raises(ConnectionError):
        browser.acquire(claimed, runtime.environment)
    assert service.get(claimed.run_id).browser_released is False
    browser.release(claimed.run_id, claimed.attempt)
    assert runtime.holder is None
    assert service.get(claimed.run_id).browser_released is True


def test_worker_capability_and_epoch_are_both_checked(browser_rig):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    before = len(runtime.commands)
    with pytest.raises(DispatcherAuthError):
        browser.invoke_worker(claimed.run_id, call(), "not-the-capability")
    with pytest.raises(DispatcherConflict):
        browser.invoke_worker(
            claimed.run_id,
            call().model_copy(update={"epoch": "old"}),
            claimed.tool_token,
        )
    with pytest.raises(DispatcherStateError):
        browser.invoke_worker(
            claimed.run_id,
            call().model_copy(update={"operation": "takeover"}),
            claimed.tool_token,
        )
    assert len(runtime.commands) == before


def test_cancelled_or_waiting_worker_cannot_operate(browser_rig):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    service.cancel(
        claimed.run_id,
        client_id="cyber-agent",
        reason="fixture",
        environment_action="retain",
    )
    before = len(runtime.commands)
    with pytest.raises(DispatcherConflict):
        browser.invoke_worker(claimed.run_id, call(), claimed.tool_token)
    assert len(runtime.commands) == before


def test_call_rechecks_revocation_after_ipc(browser_rig):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    runtime.after_call = lambda: service.cancel(
        claimed.run_id,
        client_id="cyber-agent",
        reason="fixture",
        environment_action="retain",
    )
    with pytest.raises(DispatcherConflict):
        browser.invoke_worker(claimed.run_id, call(), claimed.tool_token)


def test_operator_does_not_accept_foreign_client(browser_rig):
    _, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    request = BrowserCall(attempt=1, operation="status")
    with pytest.raises(DispatcherConflict):
        browser.invoke_client(claimed.run_id, request, "different-client")
    result = browser.invoke_client(claimed.run_id, request, claimed.client_id)
    assert result["session_id"] == "page-fixture"


def test_release_confirmation_contains_no_authentication_state(browser_rig):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    with service.database.connection() as conn:
        saved = conn.execute(select(agent_run_attempts.c.browser_json)).scalar_one()
    assert json.loads(saved) == {
        "epoch": "epoch-fixture",
        "session_id": "page-fixture",
        "released": False,
    }
    assert "browser_json" not in service.get(claimed.run_id).model_dump_json()


def test_unprivileged_policy_is_not_a_browser_permission(browser_rig):
    _, claimed, runtime, browser = browser_rig
    no_browser = replace(
        claimed,
        spec=claimed.spec.model_copy(
            update={
                "execution": claimed.spec.execution.model_copy(
                    update={"browser_access": "none"}
                ),
            }
        ),
    )
    with pytest.raises(DispatcherStateError):
        browser.acquire(no_browser, runtime.environment)
    assert not runtime.commands


def test_cancel_during_claim_does_not_resurrect_a_released_reservation(browser_rig):
    service, claimed, runtime, browser = browser_rig
    original = runtime.browser_request

    def cancel_before_reply(environment, command):
        reply = original(environment, command)
        if command["operation"] == "claim":
            service.cancel(
                claimed.run_id,
                client_id=claimed.client_id,
                reason="cancel race",
                environment_action="retain",
            )
            browser.release(claimed.run_id, claimed.attempt)
        return reply

    runtime.browser_request = cancel_before_reply
    with pytest.raises(DispatcherConflict):
        browser.acquire(claimed, runtime.environment)
    assert service.get(claimed.run_id).browser_released is True
    assert runtime.holder is None


@pytest.mark.parametrize("action", ["stop", "destroy"])
def test_single_run_cancellation_cannot_close_project_environment(browser_rig, action):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    service.cancel(
        claimed.run_id,
        client_id=claimed.client_id,
        reason="cancel fixture",
        environment_action=action,
    )
    assert service.cancellation_action(claimed.run_id) == "retain"
    browser.release(claimed.run_id, claimed.attempt)
    assert runtime.environment.state == "active"


def test_legacy_runtime_cannot_advertise_a_project_browser(database, config, run_spec):
    service = RunService(database, config)
    spec = run_spec.model_copy(
        update={
            "correlation": run_spec.correlation.model_copy(
                update={"task_kind": "execute"}
            ),
            "execution": run_spec.execution.model_copy(
                update={"browser_access": "project"}
            ),
        }
    )
    with pytest.raises(DispatcherStateError, match="persistent project browser service"):
        service.create(spec, client_id="cyber-agent")


@pytest.mark.parametrize("field", ["phone", "password"])
def test_account_fill_resolves_privately_and_never_returns_the_value(browser_rig, monkeypatch, field):
    import httpx

    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    requests = []

    def callback(url, **kwargs):
        requests.append((url, kwargs))
        assert kwargs["json"]["field"] == field
        assert "purpose" not in kwargs["json"]
        assert "selector" not in kwargs["json"]
        return httpx.Response(200, json={"value": "fixture-private-phone", "site": "https://app.test", "field": field})

    monkeypatch.setattr("agent_dispatcher.runs.browser.httpx.post", callback)
    command = call().model_copy(update={"arguments": {"tool": "browser", "arguments": {"fill_account": {
        "site": "https://app.test", "selector": "#phone", "field": field,
    }}}})
    result = browser.invoke_worker(claimed.run_id, command, claimed.tool_token)
    assert len(requests) == 1
    assert runtime.commands[-1]["arguments"]["arguments"]["private_fill"]["value"] == "fixture-private-phone"
    assert "fixture-private-phone" not in json.dumps(result)
    assert "value" not in command.arguments["arguments"]["fill_account"]


@pytest.mark.parametrize("fill", [
    {"field": "registration_password"},
    {"field": "phone", "purpose": "register"},
    {"field": "phone", "purpose": "login"},
])
def test_account_fill_never_registers(browser_rig, monkeypatch, fill):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    monkeypatch.setattr("agent_dispatcher.runs.browser.httpx.post", lambda *a, **k: pytest.fail("callback"))
    command = call().model_copy(update={"arguments": {"tool": "browser", "arguments": {"fill_account": {
        "site": "https://app.test", "selector": "#phone", **fill,
    }}}})
    with pytest.raises(DispatcherStateError, match="invalid private account fill"):
        browser.invoke_worker(claimed.run_id, command, claimed.tool_token)


def test_worker_cannot_supply_a_private_fill_value(browser_rig):
    service, claimed, runtime, browser = browser_rig
    browser.acquire(claimed, runtime.environment)
    command = call().model_copy(update={"arguments": {"tool": "browser", "arguments": {"private_fill": {"value": "injected"}}}})
    with pytest.raises(DispatcherStateError, match="cannot supply"):
        browser.invoke_worker(claimed.run_id, command, claimed.tool_token)
    assert runtime.commands[-1]["operation"] == "claim"
