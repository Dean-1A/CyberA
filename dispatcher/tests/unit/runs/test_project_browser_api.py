"""Real HTTP/auth/SQLite coverage; only the private browser service is a fake."""

import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from dispatcher_contracts import AgentBudget
from fastapi.testclient import TestClient
from pydantic import SecretStr

from agent_dispatcher.api.app import create_app
from agent_dispatcher.runs.browser import BrowserService
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.base import EnvironmentHandle

PROJECT_ID = "proj_" + "a" * 32
EPOCH = "epoch-http-fixture"
SESSION_ID = "browser-http-fixture"
CODE = "return {title: await page.title(), url: page.url()};"
TOOL_ARGUMENTS = {"tool": "browser", "arguments": {"code": CODE}}


@pytest.mark.parametrize("mismatch", [
    None, "project_id", "run_id", "attempt", "epoch", "human_account", "human_ticket",
])
def test_operator_status_is_scoped_to_exact_project_ticket(browser_api, monkeypatch, mismatch):
    rig = browser_api
    run_id = f"{PROJECT_ID}/login/lreq-aaaaaaaaaaaa"
    ticket = "lreq-aaaaaaaaaaaa"
    status = {
        "project_id": PROJECT_ID, "run_id": run_id, "attempt": 1,
        "epoch": EPOCH, "human_account": "A", "human_ticket": ticket,
        "human": True, "control": "human", "uncertain": False,
    }
    if mismatch:
        status[mismatch] = 2 if mismatch == "attempt" else "other-run"
    monkeypatch.setattr(
        BrowserService, "project_environment",
        lambda self, project_id, client_id: {"id": rig.runtime.environment.id},
    )
    monkeypatch.setattr(rig.runtime, "handle", lambda *args: rig.runtime.environment)
    calls = []

    def service(environment, command):
        calls.append(command)
        return {"ok": True, "result": status}

    monkeypatch.setattr(rig.runtime, "browser_request", service)
    response = rig.client.post(
        f"/v1/projects/{PROJECT_ID}/browser/input/{run_id}",
        headers=rig.client_headers,
        json={
            "operation": "status", "attempt": 1, "epoch": EPOCH,
            "arguments": {"account": "A", "ticket": ticket},
        },
    )
    assert len(calls) == 1 and calls[0]["arguments"]["ticket"] == ticket
    if mismatch:
        assert response.status_code == 409 and response.json() == {"detail": "not_holder"}
    else:
        assert response.status_code == 200, response.text
        assert response.json() == {"ok": True, "result": status}


@pytest.mark.parametrize("missing", ["epoch", "account", "ticket"])
def test_operator_status_requires_the_operator_receipt(browser_api, monkeypatch, missing):
    rig = browser_api
    monkeypatch.setattr(
        BrowserService, "project_environment", lambda *args: {"id": rig.runtime.environment.id}
    )
    command = {
        "operation": "status", "attempt": 1, "epoch": EPOCH,
        "arguments": {"account": "A", "ticket": "lreq-aaaaaaaaaaaa"},
    }
    if missing == "epoch":
        command.pop(missing)
    else:
        command["arguments"].pop(missing)
    response = rig.client.post(
        f"/v1/projects/{PROJECT_ID}/browser/input/{PROJECT_ID}/login/lreq-aaaaaaaaaaaa",
        headers=rig.client_headers, json=command,
    )
    assert response.status_code == 409
    assert rig.runtime.commands == []


class BrowserRuntime:
    """Model browser service receipts/control, not a browser, Docker runtime or daemon."""

    def __init__(self):
        self.environment = EnvironmentHandle("env-browser-http", "unused", "active", {})
        self.commands = []
        self.identity = None
        self.control = "ai"
        self.page = {"title": "共享项目页面", "url": "https://browser.test/project"}

    def get(self, environment_id):
        return self.handle(environment_id)

    def handle(self, environment_id):
        assert environment_id == self.environment.id
        return self.environment

    def status(self):
        return {
            **self.identity,
            "session_id": SESSION_ID,
            "epoch": EPOCH,
            "human": self.control == "human",
            "control": self.control,
            "release_pending": False,
            "uncertain": False,
            "closed": False,
        }

    def browser_request(self, environment, command):
        assert environment == self.environment
        # The actual browser service rejects explicit null optional protocol fields.
        assert all(value is not None for value in command.values())
        self.commands.append(deepcopy(command))
        identity = {key: command[key] for key in ("project_id", "run_id", "attempt")}
        operation = command["operation"]
        if operation == "claim":
            assert self.identity is None
            self.identity = identity
            return {"ok": True, "result": self.status()}
        assert identity == self.identity
        assert command["epoch"] == EPOCH
        if operation == "status":
            result = self.status()
        elif operation == "takeover":
            self.control = "human"
            result = self.status()
        elif operation == "handback":
            assert self.control == "human"
            self.control = "ai"
            result = self.status()
        elif operation in {"call", "human"}:
            if (operation == "call") != (self.control == "ai"):
                return {"ok": False, "error": {"code": "human_control"}}
            if operation == "call":
                assert command["arguments"] == TOOL_ARGUMENTS
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(self.page, ensure_ascii=False),
                        }
                    ],
                    "details": {"ok": True, "session_id": SESSION_ID},
                }
            else:
                assert command["arguments"] == {"action": "click", "x": 14, "y": 28}
                result = {"performed": True}
        else:
            raise AssertionError(f"Unexpected browser service operation: {operation}")
        return {"ok": True, "result": result}


@pytest.fixture
def browser_api(request, database, config, run_spec, monkeypatch):
    no_network = Mock(side_effect=AssertionError("real HTTP is forbidden in this test"))
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", no_network)
    access = getattr(request, "param", "project")
    profile = config.runtime_profiles[run_spec.runtime.profile]
    profile.env["CYBER_AGENT_BROWSER_SERVICE"] = "1"
    profile.options["browser_state_volume"] = True
    config = config.model_copy(
        update={
            "namespace": "browser-http",
            "approval_profiles": {},
            "clients": {
                **config.clients,
                "foreign-client": config.clients["cyber-agent"].model_copy(
                    update={"token": SecretStr("foreign-client-fixture-token")}
                ),
            },
        }
    )
    spec = run_spec.model_copy(
        update={
            "run_id": f"{PROJECT_ID}/execute/http-browser",
            "approval_profile": None,
            "correlation": run_spec.correlation.model_copy(
                update={
                    "project_id": PROJECT_ID,
                    "task_kind": "execute",
                }
            ),
            "execution": run_spec.execution.model_copy(
                update={
                    "browser_access": access,
                    # A valid non-browser capability must not grant browser access.
                    "agent_budget": AgentBudget(max_turns=5),
                }
            ),
        }
    )
    service = RunService(database, config)
    runtime = BrowserRuntime()
    daemon = SimpleNamespace(
        service=service,
        runtime=runtime,
        start=Mock(side_effect=AssertionError("daemon must not start")),
        close=Mock(side_effect=AssertionError("daemon must not close")),
    )
    app = create_app(config, database=database, daemon=daemon)
    # Deliberately do not enter TestClient's context manager/lifespan.
    client = TestClient(app)
    headers = {
        "Authorization": "Bearer client-secret",
        "X-Dispatcher-Namespace": config.namespace,
    }
    try:
        created = client.post(
            "/v1/runs", headers=headers, json={"spec": spec.model_dump(mode="json")}
        )
        assert created.status_code == 201, created.text
        # Only daemon-side setup is direct: neither claim nor acquire has an HTTP API.
        claimed = service.claim_next("browser-http-tests")
        assert claimed is not None and claimed.tool_token
        service.remember_environment(claimed, environment_id=runtime.environment.id)
        if access == "project":
            BrowserService(service, runtime).acquire(claimed, runtime.environment)
        runtime.commands.clear()
        yield SimpleNamespace(
            client=client,
            config=config,
            service=service,
            claimed=claimed,
            runtime=runtime,
            client_headers=headers,
            worker_headers={"Authorization": f"Bearer {claimed.tool_token}"},
            worker_path=f"/v1/runtime/runs/{claimed.run_id}/browser",
            client_path=f"/v1/runs/{claimed.run_id}/browser",
        )
    finally:
        client.close()
        app.state.live_tools.close()
        daemon.start.assert_not_called()
        daemon.close.assert_not_called()
        no_network.assert_not_called()


def browser_call(operation="call", **changes):
    return {
        "attempt": 1,
        "operation": operation,
        "epoch": EPOCH,
        "request_id": f"http-{operation}",
        "arguments": deepcopy(TOOL_ARGUMENTS) if operation == "call" else {},
        **changes,
    }


def test_worker_http_relays_exact_code_and_returns_this_requests_page(browser_api):
    rig = browser_api
    response = rig.client.post(
        rig.worker_path, headers=rig.worker_headers, json=browser_call()
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "ok": True,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": '{"title": "共享项目页面", "url": "https://browser.test/project"}',
                }
            ],
            "details": {"ok": True, "session_id": SESSION_ID},
        },
    }
    assert rig.runtime.commands == [
        {
            **browser_call(),
            "project_id": PROJECT_ID,
            "run_id": rig.claimed.run_id,
        }
    ]
    assert rig.runtime.environment.state == "active"


@pytest.mark.parametrize(
    "credential", ["missing", "basic", "empty", "forged", "service", "lease"]
)
def test_worker_requires_its_bearer_tool_capability(browser_api, credential):
    rig = browser_api
    authorization = {
        "missing": None,
        "basic": f"Basic {rig.claimed.tool_token}",
        "empty": "Bearer ",
        "forged": "Bearer forged-capability",
        "service": "Bearer client-secret",
        "lease": f"Bearer {rig.claimed.token}",
    }[credential]
    headers = {} if authorization is None else {"Authorization": authorization}
    response = rig.client.post(rig.worker_path, headers=headers, json=browser_call())
    assert response.status_code == 401, response.text
    assert response.json() == {
        "detail": (
            "Run approval capability required"
            if credential in {"missing", "basic", "empty"}
            else "invalid attempt capability"
        )
    }
    assert rig.runtime.commands == []


@pytest.mark.parametrize(
    "changes, detail",
    [
        ({"attempt": 2}, "attempt capability is expired or revoked"),
        ({"epoch": "old-epoch"}, "browser control epoch is stale"),
        ({"operation": "status", "epoch": None}, "browser control epoch is stale"),
    ],
)
def test_worker_attempt_and_epoch_are_bound_before_browser_service_ipc(
    browser_api, changes, detail
):
    rig = browser_api
    response = rig.client.post(
        rig.worker_path, headers=rig.worker_headers, json=browser_call(**changes)
    )
    assert response.status_code == 409, response.text
    assert response.json() == {"detail": detail}
    assert rig.runtime.commands == []


def test_worker_status_accepts_the_current_epoch(browser_api):
    rig = browser_api
    response = rig.client.post(
        rig.worker_path, headers=rig.worker_headers, json=browser_call("status")
    )
    assert response.status_code == 200, response.text
    assert response.json()["result"] == rig.runtime.status()
    assert [command["operation"] for command in rig.runtime.commands] == ["status"]


@pytest.mark.parametrize("operation", ["takeover", "human", "handback"])
def test_worker_cannot_use_operator_actions(browser_api, operation):
    rig = browser_api
    response = rig.client.post(
        rig.worker_path, headers=rig.worker_headers, json=browser_call(operation)
    )
    assert response.status_code == 422, response.text
    assert response.json() == {"detail": "worker cannot change browser control"}
    assert rig.runtime.commands == []


@pytest.mark.parametrize("endpoint", ["worker", "client"])
@pytest.mark.parametrize(
    "changes, field",
    [
        ({"attempt": 0}, "attempt"),
        ({"attempt": True}, "attempt"),
        ({"attempt": "1"}, "attempt"),
        ({"epoch": None}, None),
        ({"request_id": None}, None),
        ({"project_id": "forged-project"}, "project_id"),
    ],
)
def test_http_schema_rejects_invalid_identity_and_missing_action_receipts(
    browser_api, endpoint, changes, field
):
    rig = browser_api
    response = rig.client.post(
        getattr(rig, f"{endpoint}_path"),
        headers=getattr(rig, f"{endpoint}_headers"),
        json=browser_call("call" if endpoint == "worker" else "takeover", **changes),
    )
    assert response.status_code == 422, response.text
    errors = response.json()["detail"]
    assert isinstance(errors, list)
    if field is not None:
        assert any(error["loc"] == [field] for error in errors)
    else:
        assert any(
            "browser actions require epoch and request_id" in error["msg"]
            for error in errors
        )
    assert rig.runtime.commands == []


@pytest.mark.parametrize(
    "credential, namespace, status, detail",
    [
        ("missing", "browser-http", 401, "Dispatcher service token required"),
        ("basic", "browser-http", 401, "Dispatcher service token required"),
        ("forged", "browser-http", 401, "Invalid Dispatcher service token"),
        ("worker", "browser-http", 401, "Invalid Dispatcher service token"),
        ("service", None, 409, "Dispatcher namespace mismatch"),
        ("service", "other-namespace", 409, "Dispatcher namespace mismatch"),
        ("foreign", "browser-http", 409, "browser Run is not owned by this client"),
    ],
)
def test_operator_checks_service_token_namespace_and_client_ownership(
    browser_api, credential, namespace, status, detail
):
    rig = browser_api
    authorization = {
        "missing": None,
        "basic": "Basic client-secret",
        "forged": "Bearer forged-token",
        "worker": f"Bearer {rig.claimed.tool_token}",
        "service": "Bearer client-secret",
        "foreign": "Bearer foreign-client-fixture-token",
    }[credential]
    headers = {} if authorization is None else {"Authorization": authorization}
    if namespace is not None:
        headers["X-Dispatcher-Namespace"] = namespace
    response = rig.client.post(
        rig.client_path, headers=headers, json={"attempt": 1, "operation": "status"}
    )
    assert response.status_code == status, response.text
    assert response.json() == {"detail": detail}
    assert rig.runtime.commands == []


@pytest.mark.parametrize("epoch_field", [{}, {"epoch": None}])
def test_operator_status_discovers_complete_browser_service_receipt(browser_api, epoch_field):
    rig = browser_api
    response = rig.client.post(
        rig.client_path,
        headers=rig.client_headers,
        json={"attempt": 1, "operation": "status", **epoch_field},
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "ok": True,
        "result": {
            "project_id": PROJECT_ID,
            "run_id": rig.claimed.run_id,
            "attempt": 1,
            "epoch": EPOCH,
            "session_id": SESSION_ID,
            "human": False,
            "control": "ai",
            "release_pending": False,
            "uncertain": False,
            "closed": False,
        },
    }
    assert rig.runtime.commands == [
        {
            "project_id": PROJECT_ID,
            "run_id": rig.claimed.run_id,
            "attempt": 1,
            "operation": "status",
            "epoch": EPOCH,
            "arguments": {},
        }
    ]


@pytest.mark.parametrize(
    "operation, changes, detail",
    [
        ("status", {"attempt": 2}, "attempt capability is expired or revoked"),
        ("takeover", {"epoch": "old-epoch"}, "browser control epoch is stale"),
        ("human", {"epoch": "old-epoch"}, "browser control epoch is stale"),
        ("handback", {"epoch": "old-epoch"}, "browser control epoch is stale"),
        ("call", {}, "unsupported browser operator action"),
    ],
)
def test_operator_rejects_wrong_attempt_epoch_and_worker_action(
    browser_api, operation, changes, detail
):
    rig = browser_api
    response = rig.client.post(
        rig.client_path,
        headers=rig.client_headers,
        json=browser_call(operation, **changes),
    )
    assert response.status_code == (422 if operation == "call" else 409), response.text
    assert response.json() == {"detail": detail}
    assert rig.runtime.commands == []


def test_operator_handoff_and_worker_use_the_same_page_and_receipt(browser_api):
    rig = browser_api
    status = rig.client.post(
        rig.client_path,
        headers=rig.client_headers,
        json={"attempt": 1, "operation": "status", "epoch": None},
    )
    assert status.status_code == 200, status.text
    receipt = status.json()["result"]
    assert receipt["epoch"] == EPOCH and receipt["session_id"] == SESSION_ID
    takeover = rig.client.post(
        rig.client_path,
        headers=rig.client_headers,
        json=browser_call("takeover", epoch=receipt["epoch"]),
    )
    assert takeover.status_code == 200, takeover.text
    assert takeover.json() == {
        "ok": True,
        "result": {**receipt, "human": True, "control": "human"},
    }

    worker = rig.client.post(
        rig.worker_path,
        headers=rig.worker_headers,
        json=browser_call(request_id="while-human"),
    )
    assert worker.status_code == 409, worker.text
    assert worker.json() == {"detail": "human_control"}
    human = rig.client.post(
        rig.client_path,
        headers=rig.client_headers,
        json=browser_call(
            "human",
            epoch=receipt["epoch"],
            arguments={"action": "click", "x": 14, "y": 28},
        ),
    )
    assert human.status_code == 200, human.text
    assert human.json() == {"ok": True, "result": {"performed": True}}
    handback = rig.client.post(
        rig.client_path,
        headers=rig.client_headers,
        json=browser_call("handback", epoch=receipt["epoch"]),
    )
    assert handback.status_code == 200, handback.text
    assert handback.json() == {"ok": True, "result": receipt}

    worker = rig.client.post(
        rig.worker_path,
        headers=rig.worker_headers,
        json=browser_call(epoch=receipt["epoch"], request_id="after-handback"),
    )
    assert worker.status_code == 200, worker.text
    result = worker.json()["result"]
    assert json.loads(result["content"][0]["text"]) == {
        "title": "共享项目页面",
        "url": "https://browser.test/project",
    }
    assert result["details"] == {"ok": True, "session_id": receipt["session_id"]}
    assert [c["operation"] for c in rig.runtime.commands] == [
        "status",
        "takeover",
        "call",
        "human",
        "handback",
        "call",
    ]
    assert rig.runtime.commands[-1]["arguments"] == TOOL_ARGUMENTS
    assert rig.runtime.commands[-1]["request_id"] == "after-handback"
    assert all(c["epoch"] == receipt["epoch"] for c in rig.runtime.commands)


@pytest.mark.parametrize("browser_api", ["none"], indirect=True)
@pytest.mark.parametrize(
    "endpoint, operation",
    [
        ("worker", "call"),
        ("worker", "status"),
        ("client", "status"),
        ("client", "takeover"),
    ],
)
def test_none_policy_denies_even_a_valid_attempt_capability(
    browser_api, endpoint, operation
):
    rig = browser_api
    response = rig.client.post(
        getattr(rig, f"{endpoint}_path"),
        headers=getattr(rig, f"{endpoint}_headers"),
        json=browser_call(operation),
    )
    assert response.status_code == 422, response.text
    assert response.json() == {"detail": "project browser is not enabled for this Run"}
    assert rig.runtime.commands == []


def test_http_cancel_revokes_worker_and_operator_before_browser_service_ipc(browser_api):
    rig = browser_api
    cancelled = rig.client.post(
        f"/v1/runs/{rig.claimed.run_id}/cancel",
        headers=rig.client_headers,
        json={"reason": "HTTP fixture cancellation", "environment_action": "retain"},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    for endpoint, operation in [
        ("worker", "call"),
        ("worker", "status"),
        ("client", "status"),
        ("client", "takeover"),
    ]:
        response = rig.client.post(
            getattr(rig, f"{endpoint}_path"),
            headers=getattr(rig, f"{endpoint}_headers"),
            json=browser_call(operation),
        )
        assert response.status_code == 409, response.text
        assert response.json() == {"detail": "attempt capability is expired or revoked"}
    assert rig.runtime.commands == []
    assert rig.runtime.environment.state == "active"


def test_valid_headers_cannot_relay_a_run_owned_by_another_namespace(browser_api):
    rig = browser_api
    config = rig.config.model_copy(update={"namespace": "other-namespace"})
    service = RunService(rig.service.database, config)
    app = create_app(
        config,
        database=service.database,
        daemon=SimpleNamespace(service=service, runtime=rig.runtime),
    )
    client = TestClient(app)
    try:
        for endpoint in ["worker", "client"]:
            headers = {
                **getattr(rig, f"{endpoint}_headers"),
                "X-Dispatcher-Namespace": config.namespace,
            }
            response = client.post(
                getattr(rig, f"{endpoint}_path"),
                headers=headers,
                json=browser_call("status"),
            )
            assert response.status_code == 404, response.text
            assert response.json() == {"detail": "run does not exist"}
        assert rig.runtime.commands == []
    finally:
        client.close()
        app.state.live_tools.close()


@pytest.mark.parametrize("error", [TimeoutError, ConnectionError, OSError])
def test_browser_service_transport_failure_is_bounded_and_never_retried(
    browser_api, monkeypatch, error
):
    rig = browser_api
    transport = Mock(side_effect=error("private browser service transport diagnostics"))
    monkeypatch.setattr(rig.runtime, "browser_request", transport)
    response = rig.client.post(
        rig.worker_path, headers=rig.worker_headers, json=browser_call()
    )
    assert response.status_code == 503, response.text
    assert response.json() == {
        "detail": "browser transport failed; observe before repeating an action"
    }
    transport.assert_called_once_with(
        rig.runtime.environment,
        {
            **browser_call(),
            "project_id": PROJECT_ID,
            "run_id": rig.claimed.run_id,
        },
    )


@pytest.mark.parametrize("browser_api", ["none"], indirect=True)
def test_identity_policy_is_server_selected_and_http_worker_never_claims(browser_api, monkeypatch):
    from sqlalchemy import update

    from agent_dispatcher.persistence import agent_runs

    rig = browser_api
    spec = rig.claimed.spec.model_dump(mode="json")
    spec["execution"]["identity_sessions"] = {"site": "https://browser.test", "accounts": ["A"]}
    with rig.service.database.transaction() as conn:
        conn.execute(update(agent_runs).where(agent_runs.c.id == rig.claimed.run_id).values(spec_json=json.dumps(spec)))
    monkeypatch.setattr(rig.runtime, "handle", lambda environment_id: rig.runtime.environment)
    commands = []
    monkeypatch.setattr(rig.runtime, "browser_request", lambda env, command: commands.append(command) or {"ok": True, "result": {"sessions": []}})
    body = {"operation": "identity", "attempt": 1, "request_id": "identity-http", "arguments": {
        "action": "list", "policy": {"site": "https://forged.test", "accounts": ["A", "B"]}}}
    result = rig.client.post(rig.worker_path, headers=rig.worker_headers, json=body)
    assert result.status_code == 200, result.text
    assert [command["operation"] for command in commands] == ["identity"]
    assert commands[0]["arguments"]["policy"] == spec["execution"]["identity_sessions"]
    assert "epoch" not in commands[0]
    commands.clear()
    body["attempt"] = 2
    assert rig.client.post(rig.worker_path, headers=rig.worker_headers, json=body).status_code == 409
    assert commands == []
    manager = BrowserService(rig.service, rig.runtime)
    manager.register_identity(rig.claimed)
    monkeypatch.setattr(rig.runtime, "browser_request", lambda env, command: commands.append(command) or {"ok": True, "result": {"released": True}})
    manager.release(rig.claimed.run_id, rig.claimed.attempt)
    assert [command["operation"] for command in commands] == ["identity_release"]
    commands.clear()
    manager.release(rig.claimed.run_id, rig.claimed.attempt)
    assert commands == []


@pytest.mark.parametrize("browser_api", ["none"], indirect=True)
def test_runs_with_identities_require_gateway_injection_and_see_one_path(browser_api, monkeypatch):
    from dataclasses import replace
    from types import SimpleNamespace

    from sqlalchemy import update

    from agent_dispatcher.agents.base import PreparedWorker
    from agent_dispatcher.persistence import agent_runs
    from agent_dispatcher.runs import admission
    from agent_dispatcher.runs.executor import RunExecutor
    from agent_dispatcher.runs.rows import DispatcherStateError

    rig = browser_api
    raw = rig.claimed.spec.model_dump(mode="json")
    raw["execution"]["identity_sessions"] = {"site": "https://browser.test", "accounts": ["A"]}
    spec = type(rig.claimed.spec).model_validate(raw)
    anonymous = type(rig.claimed.spec).model_validate(
        {**raw, "execution": {**raw["execution"], "identity_sessions": {"site": "https://browser.test", "accounts": []}}})
    # Without gateway injection a Run with published identities is refused before it starts.
    rig.service.config.gateway_identity_token = None
    with pytest.raises(DispatcherStateError, match="gateway identity injection"):
        admission.validate_execution_profiles(rig.service.config, spec)
    admission.validate_execution_profiles(rig.service.config, anonymous)  # no identity to inject
    rig.service.config.gateway_identity_token = SecretStr(GATEWAY_TOKEN)
    admission.validate_execution_profiles(rig.service.config, spec)

    # The Worker gets the policy and nothing that switches between paths.
    claimed = replace(rig.claimed, spec=spec)
    executor = SimpleNamespace(config=rig.service.config, browser=SimpleNamespace(register_identity=lambda claimed: None))
    env = RunExecutor._with_browser_access(executor, claimed, None, PreparedWorker(command=[], env={})).env
    assert "AGENT_DISPATCHER_IDENTITY_SESSIONS" in env
    assert not any("GATEWAY" in name for name in env)

    with rig.service.database.transaction() as conn:
        conn.execute(update(agent_runs).where(agent_runs.c.id == rig.claimed.run_id).values(spec_json=json.dumps(raw)))
    monkeypatch.setattr(rig.runtime, "handle", lambda environment_id: rig.runtime.environment)
    commands = []
    monkeypatch.setattr(rig.runtime, "browser_request", lambda env, command: commands.append(command) or {"ok": True, "result": {}})
    body = {"operation": "identity", "attempt": 1, "request_id": "identity-grant", "arguments": {
        "action": "gateway_grant", "site": "https://browser.test", "account": "A", "version": "v1"}}
    result = rig.client.post(rig.worker_path, headers=rig.worker_headers, json=body)
    assert result.status_code == 200, result.text
    assert [command["operation"] for command in commands] == ["identity"]


def test_old_run_has_no_implicit_identity_sessions(browser_api):
    rig = browser_api
    result = rig.client.post(rig.worker_path, headers=rig.worker_headers, json={
        "operation": "identity", "attempt": 1, "request_id": "identity-old", "arguments": {"action": "list"}})
    assert result.status_code == 422
    assert rig.runtime.commands == []


GATEWAY_TOKEN = "gateway-identity-fixture-token-0123456789"
GRANT = "cai_" + "g" * 43


@pytest.mark.parametrize("browser_api", ["none"], indirect=True)
def test_gateway_identity_returns_credentials_only_for_a_live_authorized_grant(browser_api, monkeypatch):
    from sqlalchemy import update

    from agent_dispatcher.persistence import agent_runs

    rig = browser_api
    spec = rig.claimed.spec.model_dump(mode="json")
    spec["execution"]["identity_sessions"] = {"site": "https://browser.test", "accounts": ["A"]}
    with rig.service.database.transaction() as conn:
        conn.execute(update(agent_runs).where(agent_runs.c.id == rig.claimed.run_id).values(spec_json=json.dumps(spec)))
    body = {"project_id": PROJECT_ID, "token": GRANT, "url": "https://browser.test/api/items"}
    path = "/v1/gateway/identity"
    assert rig.client.post(path, json=body).status_code == 503  # not configured
    rig.service.config.gateway_identity_token = SecretStr(GATEWAY_TOKEN)
    assert rig.client.post(path, json=body).status_code == 401
    # Client service tokens are not gateway tokens.
    assert rig.client.post(path, json=body, headers=rig.client_headers).status_code == 401
    gateway = {"Authorization": "Bearer " + GATEWAY_TOKEN}
    monkeypatch.setattr(BrowserService, "project_environment", lambda self, project_id, client_id: {"id": rig.runtime.environment.id})
    monkeypatch.setattr(rig.runtime, "handle", lambda environment_id, client_id=None: rig.runtime.environment)
    commands = []
    service_result = {"run_id": rig.claimed.run_id, "attempt": 1, "site": "https://browser.test", "account": "A",
                    "version": "00000000-0000-0000-0000-00000000000a", "expires_at": 2_000_000_000,
                    "cookie": "sid=fixture", "authorization": None}
    monkeypatch.setattr(rig.runtime, "browser_request",
                        lambda env, command: commands.append(command) or {"ok": True, "result": dict(service_result)})
    manager = BrowserService(rig.service, rig.runtime)
    # Before the Run registered its identity sessions there is no live grant holder.
    assert rig.client.post(path, json=body, headers=gateway).status_code == 409
    manager.register_identity(rig.claimed)
    response = rig.client.post(path, json=body, headers=gateway)
    assert response.status_code == 200, response.text
    assert response.json()["result"]["cookie"] == "sid=fixture"
    assert "run_id" not in response.json()["result"]
    assert commands[-1] == {"operation": "identity_inject", "project_id": PROJECT_ID,
                            "run_id": PROJECT_ID + "/gateway/identity", "attempt": 1,
                            "arguments": {"token": GRANT, "url": body["url"]}}
    service_result["account"] = "B"  # not in the frozen policy
    assert rig.client.post(path, json=body, headers=gateway).status_code == 409
    service_result["account"] = "A"
    monkeypatch.setattr(rig.runtime, "browser_request", lambda env, command: (
        {"ok": True, "result": {"released": True}} if command["operation"] == "identity_release"
        else {"ok": True, "result": dict(service_result)}))
    manager.release(rig.claimed.run_id, rig.claimed.attempt)
    assert rig.client.post(path, json=body, headers=gateway).status_code == 409
    for bad in ({**body, "token": "not-a-grant"}, {**body, "url": "file:///etc/passwd"}, {**body, "extra": 1}):
        assert rig.client.post(path, json=bad, headers=gateway).status_code == 422


def test_worker_endpoint_cannot_ask_for_injected_credentials(browser_api):
    rig = browser_api
    response = rig.client.post(rig.worker_path, headers=rig.worker_headers, json={
        "operation": "identity_inject", "attempt": 1, "request_id": "inject",
        "arguments": {"token": GRANT, "url": "https://browser.test/"}})
    assert response.status_code == 422
    assert rig.runtime.commands == []
