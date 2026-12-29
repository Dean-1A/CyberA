"""browser_login through the live-tool service: receipts, deferred effects and waits.

The shared project browser is the only login path; these tests drive it with
the fake Dispatcher browser client from test_project_browser.
"""

import threading
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from dispatcher_contracts.models import CorrelationMetadata
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, select

from cyber_agent.api.errors import install_errors
from cyber_agent.core import login_requests
from cyber_agent.core.errors import DependencyUnavailable, StateConflict
from cyber_agent.core.project_browser import ProjectBrowsers
from cyber_agent.persistence import tables
from cyber_agent.scenarios.investigation import repository
from cyber_agent.scenarios.investigation.dast import project_browser as login
from tests.binding_support import binding_stub
from tests.unit.login.test_project_browser import Client, hand_back

# invoke() requires the invocation correlation to equal the Run's, and routes by
# its task_kind like the Dispatcher does.
CORRELATION = CorrelationMetadata(
    project_id="project", scenario="dast", work_item_id="run", task_kind="execute"
)

def test_rollback_reservations_are_cleared_before_project_lock_release():
    from cyber_agent.scenarios.investigation.live_tools import (
        committed_effects,
        defer_effect,
        rollback_effects,
    )

    order = []

    @contextmanager
    def project_lock():
        try:
            yield
        finally:
            order.append("unlock")

    with pytest.raises(RuntimeError):
        with committed_effects(), project_lock(), rollback_effects():
            defer_effect(
                lambda: order.append("publish"), lambda: order.append("rollback")
            )
            raise RuntimeError("transaction failed")
    assert order == ["rollback", "unlock"]


@pytest.fixture
def live_service(monkeypatch, tmp_path):
    from cyber_agent.core.projects.models import ProjectStatus
    from cyber_agent.scenarios.investigation import live_tools

    # Each concurrent request needs its own connection: StaticPool would let
    # another request's connection.close() roll back an in-flight receipt.
    engine = create_engine(
        f"sqlite:///{tmp_path / 'live-tools.db'}",
        connect_args={"check_same_thread": False},
    )
    metadata = MetaData()
    for source in (tables.investigation_tool_receipts, tables.investigation_hints, tables.investigation_dast_entries, tables.login_profiles):
        columns = []
        for column in source.c:
            kind = Integer() if column.primary_key else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(
                    column.name,
                    kind,
                    primary_key=column.primary_key,
                    nullable=column.nullable,
                )
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    state = SimpleNamespace(
        transaction_state=threading.local(), fail_commit=False, published=[]
    )
    lock = threading.RLock()

    @contextmanager
    def transaction():
        try:
            with engine.begin() as conn:
                state.transaction_state.active = True
                yield conn
                if state.fail_commit:
                    raise RuntimeError("commit failed secret-diagnostic")
        finally:
            state.transaction_state.active = False

    project = SimpleNamespace(
        id="project", title="Fixture", project_type="dast", status=ProjectStatus.ACTIVE,
        require_capability=lambda _capability: None,
    )
    run = SimpleNamespace(
        run_id="run",
        task_kind="execute",
        status="running",
        project_id="project",
        context={"runtime_version": "fixture"},
        spec=SimpleNamespace(
            correlation=CORRELATION,
            execution=SimpleNamespace(browser_access="project"),
            live_tools=[
                SimpleNamespace(
                    name="browser_login",
                    input_schema=login.ProjectLoginArguments.model_json_schema(),
                )
            ],
        ),
    )
    scenario = SimpleNamespace(
        binding=binding_stub(handle_live_tool=login.handle_live_tool),
        run_is_active=lambda *args: True,
        config=None,
    )
    coordinator = SimpleNamespace(
        database=SimpleNamespace(connection=engine.connect, transaction=transaction),
        locks=SimpleNamespace(for_project=lambda project_id: lock),
        scenarios=SimpleNamespace(
            require_writable=lambda *args: None, get=lambda *args: scenario
        ),
        results=SimpleNamespace(run_kinds={}),
    )
    monkeypatch.setattr(live_tools, "get_run", lambda *args: run)
    monkeypatch.setattr(live_tools, "lock_run", lambda *args: (project, run))
    monkeypatch.setattr(login, "get_project", lambda *args: project)
    monkeypatch.setattr(login, "get_run", lambda *args: run)
    monkeypatch.setattr(
        login, "unavailable", lambda *args: None
    )  # No persisted "no account" Hint in this fixture.
    monkeypatch.setattr(
        login, "expected_accounts", lambda *args: ["A", "B"]
    )  # A dual-account project.

    original_activate = login_requests.activate

    def publish(request_id):
        assert not getattr(state.transaction_state, "active", False)
        acquired = []

        def probe():
            acquired.append(lock.acquire(timeout=1))
            if acquired[-1]:
                lock.release()

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join(2)
        assert acquired == [True], "takeover publication held project RLock"
        state.published.append(request_id)
        return original_activate(request_id)

    monkeypatch.setattr(login_requests, "activate", publish)
    state.client = Client()
    state.manager = ProjectBrowsers(lambda _config: state.client)
    state.manager.handback_finalizer = lambda session, receipt: login.finish_project_handback(
        coordinator.database, coordinator.locks, session, receipt, state.manager,
    )
    monkeypatch.setattr(login, "browsers", state.manager)
    monkeypatch.setattr("cyber_agent.core.project_browser.browsers", state.manager)
    state.service = live_tools.LiveToolService(coordinator)
    state.project, state.run, state.scenario = project, run, scenario
    state.engine = engine
    state.lock = lock
    state.invocation = lambda call_id="call", **args: SimpleNamespace(
        run_id="run",
        attempt=1,
        tool_call_id=call_id,
        tool_name="browser_login",
        correlation=CORRELATION,
        arguments={"action": "request_credential", "text": "请登录", **args},
    )
    state.session_id = lambda request_id: login_requests.status(request_id)[
        "session_id"
    ]
    yield state
    login_requests._requests.clear()
    engine.dispose()


def test_new_login_after_handback_opens_a_new_wait_and_replays_stay_idempotent(
    live_service, wait_client, monkeypatch
):
    state = live_service
    cards = []
    monkeypatch.setattr(
        "cyber_agent.core.project_browser.notify_login_request",
        lambda status, **fields: cards.append((status, fields["session_id"])),
    )
    invocation = state.invocation()
    original = state.service.invoke(invocation)
    assert original["status"] == "pending" and len(state.published) == 1
    sid = state.session_id(original["request_id"])
    assert sid.startswith("pb-") and state.client.human is True
    hand_back(state.manager, sid)
    assert state.service.invoke(invocation) == original  # Immutable receipt.
    new_call = state.invocation("new-call")
    second = state.service.invoke(new_call)
    assert second["status"] == "pending" and second["request_id"] != original["request_id"]
    assert second["_dispatcher_wait"]["request_id"] == second["request_id"]
    second_sid = state.session_id(second["request_id"])
    assert second_sid != sid
    assert state.service.invoke(new_call) == second
    assert state.service.invoke(state.invocation("while-pending")) == second
    assert state.service.invoke(invocation) == original
    assert _poll(wait_client, original["request_id"]).json()["status"] == "handed_back"
    assert _poll(wait_client, second["request_id"]).json()["status"] == "pending"
    assert hand_back(state.manager, sid)["handed_back"] is True
    assert state.client.human  # Historical readback does not hand back the new ticket.
    with pytest.raises(StateConflict):
        state.manager.human_action(sid, "click", x=1, y=1)
    assert hand_back(state.manager, second_sid)["handed_back"]
    assert state.published == [original["request_id"], second["request_id"]]
    assert cards == [("pending", sid), ("pending", second_sid)]
    with state.engine.connect() as conn:
        assert len(conn.execute(select(tables.investigation_tool_receipts)).all()) == 3
    with pytest.raises(repository.SolvingConflict, match="another payload"):
        state.service.invoke(state.invocation(text="另一个原因"))


@pytest.mark.parametrize("failure", ["receipt", "commit"])
def test_failed_receipt_or_commit_publishes_no_takeover(
    live_service, monkeypatch, failure
):
    from cyber_agent.scenarios.investigation import live_tools

    state = live_service
    original_store = live_tools.store_receipt

    def fail_store(*args):
        original_store(*args)
        assert login_requests.for_runs({state.run.run_id}) == []
        raise RuntimeError("receipt failed secret-diagnostic")

    if failure == "receipt":
        monkeypatch.setattr(live_tools, "store_receipt", fail_store)
    else:
        state.fail_commit = True
    with pytest.raises(RuntimeError):
        state.service.invoke(state.invocation())
    # The Worker page is only taken over after the receipt commits.
    assert state.published == [] and state.client.human is False
    assert not any(
        item["status"] == "pending" for item in login_requests._requests.values()
    )
    with state.engine.connect() as conn:
        assert conn.execute(select(tables.investigation_tool_receipts)).all() == []
    state.fail_commit = False
    monkeypatch.setattr(live_tools, "store_receipt", original_store)
    assert state.service.invoke(state.invocation())["status"] == "pending"
    assert state.client.human is True


def test_asgi_limiter_two_handles_many_pending_calls_and_health(live_service):
    import anyio
    import httpx
    from fastapi import FastAPI

    state = live_service
    app = FastAPI()
    install_errors(app)

    @app.post("/tool/{call_id}")
    def tool(call_id: str):
        return state.service.invoke(state.invocation(call_id))

    @app.get("/health")
    def health():
        return {"ok": True}

    async def exercise():
        limiter = anyio.to_thread.current_default_thread_limiter()
        previous = limiter.total_tokens
        limiter.total_tokens = 2
        responses = []
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://offline"
            ) as client:

                async def call(index):
                    response = await client.post(f"/tool/call-{index}")
                    assert response.status_code == 200
                    assert response.json()["status"] == "pending"
                    responses.append(response.json())

                with anyio.fail_after(3):
                    async with anyio.create_task_group() as group:
                        for index in range(8):
                            group.start_soon(call, index)
                        health_response = await client.get("/health")
                        assert (
                            health_response.status_code == 200
                            and health_response.json()["ok"]
                        )
                assert len(responses) == 8
                assert len({response["request_id"] for response in responses}) == 1
        finally:
            limiter.total_tokens = previous

    anyio.run(exercise)
    assert len(state.published) == 1
    with state.engine.connect() as conn:
        call_ids = (
            conn.execute(select(tables.investigation_tool_receipts.c.tool_call_id))
            .scalars()
            .all()
        )
        assert set(call_ids) == {f"call-{index}" for index in range(8)}


def test_account_not_provided_at_creation_is_never_requested(live_service, monkeypatch):
    monkeypatch.setattr(login, "expected_accounts", lambda *args: ["A"])  # Single account.
    receipt = live_service.service.invoke(live_service.invocation(account="B"))
    assert receipt["status"] == "unavailable" and receipt["account"] == "B"
    assert "未提供账号 B" in receipt["note"]
    assert live_service.published == [] and live_service.client.human is False
    assert live_service.service.invoke(live_service.invocation("a", account="A"))[
        "status"
    ] == "pending"


def test_run_without_project_browser_cannot_request_login(live_service):

    live_service.run.spec.execution.browser_access = None
    with pytest.raises(StateConflict):
        live_service.service.invoke(live_service.invocation())
    assert live_service.published == [] and live_service.client.calls == []


@pytest.fixture
def wait_client(live_service):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.scenarios.investigation.live_tools import create_router

    app = FastAPI()
    install_errors(app)
    app.include_router(
        create_router(
            lambda: live_service.service.coordinator, "callback-token", "test"
        )
    )
    with TestClient(app) as client:
        client.headers.update(
            {"Authorization": "Bearer callback-token", "X-Dispatcher-Namespace": "test"}
        )
        yield client


def _poll(client, request_id, **owner):
    return client.post(
        f"/internal/dispatcher/tool-waits/{request_id}",
        json={"run_id": "run", "attempt": 1, **owner},
    )


def test_wait_reconciles_failed_browser_outside_business_locks(
    live_service, wait_client, monkeypatch
):
    state = live_service
    original = state.service.invoke(state.invocation())
    browser_command = state.client.browser_command
    probes = []

    def command(run_id, attempt, operation, **kwargs):
        if operation == "status":
            assert not getattr(state.transaction_state, "active", False)

            def probe_lock():
                acquired = state.lock.acquire(timeout=1)
                probes.append(acquired)
                if acquired:
                    state.lock.release()

            thread = threading.Thread(target=probe_lock)
            thread.start()
            thread.join(2)
            assert probes == [True]
            return {
                "project_id": state.project.id,
                "run_id": run_id,
                "attempt": attempt,
                "epoch": state.client.epoch,
                "human": True,
                "control": "human",
                "human_account": "A",
                "human_ticket": original["request_id"],
                "uncertain": True,
            }
        return browser_command(run_id, attempt, operation, **kwargs)

    monkeypatch.setattr(state.client, "browser_command", command)
    response = _poll(wait_client, original["request_id"])
    assert response.status_code == 200, response.text
    value = response.json()
    assert value["status"] == "cancelled" and not value["pending"]
    assert value["reason"] == "browser_unavailable"
    assert value["handed_back"] is False
    assert probes == [True]
    assert state.client.cancelled == []  # The short callback only queues cleanup.
    session = state.manager.list_sessions()[0]
    assert not session["human"] and session["recovery_required"]
    assert session["failure_code"] == "browser_result_unknown"
    assert session["cleanup_pending"]
    state.manager.recover()
    assert state.client.cancelled[0][1]["expected_attempt"] == 1


def test_wait_transport_outage_does_not_claim_lease_lost(
    live_service, wait_client, monkeypatch
):
    import httpx

    state = live_service
    original = state.service.invoke(state.invocation())

    def unavailable(*args, **kwargs):
        raise httpx.ConnectError("fixture status unavailable")

    monkeypatch.setattr(state.client, "browser_command", unavailable)
    response = _poll(wait_client, original["request_id"])
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "pending"
    assert state.client.cancelled == []


@pytest.mark.parametrize("no_account", [False, True])
def test_wait_confirms_lost_handback_reply_through_business_policy(
    live_service, wait_client, monkeypatch, no_account
):
    import httpx

    state = live_service
    request = state.service.invoke(state.invocation())
    sid = state.session_id(request["request_id"])
    session = state.manager.begin_handback(sid)
    original = state.client.browser_command
    identities = []

    def handback(run_id, attempt, operation, **kwargs):
        if operation != "handback":
            return original(run_id, attempt, operation, **kwargs)
        identities.append(kwargs["request_id"])
        state.client.human = False
        if len(identities) == 1:
            raise httpx.ReadTimeout("fixture successful handback reply lost")
        return {"human": False}

    monkeypatch.setattr(state.client, "browser_command", handback)
    with pytest.raises(DependencyUnavailable) as failure:
        state.manager.handback_rpc(session)
    assert getattr(failure.value, "code", None) == "browser_transport_error"
    assert login_requests.status(request["request_id"])["pending"]
    if no_account:
        monkeypatch.setattr(login, "unavailable", lambda *args: {"available": False})
    response = _poll(wait_client, request["request_id"])
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == ("cancelled" if no_account else "handed_back")
    if no_account:
        assert result["reason"] == "operator_no_account" and not result["handed_back"]
    assert identities == [f"handback-{request['request_id']}"] * 2
    assert state.manager.session_view(sid)["handback_pending"] is False


def test_wait_status_busy_lock_is_a_short_retry_not_another_blocked_http_worker(
    live_service, wait_client
):
    original = live_service.service.invoke(live_service.invocation())
    acquired = threading.Event()
    release = threading.Event()

    def hold_project():
        with live_service.lock:
            acquired.set()
            release.wait(2)

    thread = threading.Thread(target=hold_project)
    thread.start()
    assert acquired.wait(1)
    try:
        assert _poll(wait_client, original["request_id"]).status_code == 503
        assert login_requests.status(original["request_id"])["status"] == "pending"
    finally:
        release.set()
        thread.join(3)
    assert _poll(wait_client, original["request_id"]).status_code == 200
    assert len(live_service.published) == 1


def test_wait_marker_and_short_poll_return_same_request_final(
    live_service, wait_client
):
    import time

    from sqlalchemy.pool import QueuePool

    state = live_service
    assert isinstance(state.engine.pool, QueuePool)
    started = time.monotonic()
    invocation = state.invocation()
    original = state.service.invoke(invocation)
    assert time.monotonic() - started < 2
    assert original["_dispatcher_wait"] == {
        "kind": "human_login",
        "request_id": original["request_id"],
        "run_id": "run",
        "attempt": 1,
        "expires_at": original["expires_at"],
        "poll_after_seconds": 2,
    }
    assert original["expires_at"] > time.time()
    for _ in range(3):
        started = time.monotonic()
        response = _poll(wait_client, original["request_id"])
        assert time.monotonic() - started < 2
        assert response.status_code == 200, response.text
        status = response.json()
        assert status["pending"] is True and status["status"] == "pending"
        for key in ("request_id", "run_id", "attempt", "expires_at"):
            assert status[key] == original[key]
        assert "_dispatcher_wait" not in status
    hand_back(state.manager, state.session_id(original["request_id"]))
    final = _poll(wait_client, original["request_id"])
    assert final.status_code == 200
    assert final.json()["status"] == "handed_back" and final.json()["pending"] is False
    assert final.json()["request_id"] == original["request_id"]
    assert "_dispatcher_wait" not in final.json()
    assert state.service.invoke(invocation) == original  # Receipt remains pending.
    assert len(login_requests._requests) == len(state.published) == 1
    with state.engine.connect() as conn:
        assert len(conn.execute(select(tables.investigation_tool_receipts)).all()) == 1


@pytest.mark.parametrize(
    "headers,code",
    [
        ({"Authorization": ""}, 401),
        ({"Authorization": "Bearer callback-token-extra"}, 401),
        ({"Authorization": "Bearer admin-token"}, 401),
        ({"X-Dispatcher-Namespace": "other"}, 409),
    ],
)
def test_wait_callback_authentication_is_exact(
    live_service, wait_client, headers, code
):
    original = live_service.service.invoke(live_service.invocation())
    response = wait_client.post(
        f"/internal/dispatcher/tool-waits/{original['request_id']}",
        headers=headers,
        json={"run_id": "run", "attempt": 1},
    )
    assert response.status_code == code
    assert _poll(wait_client, original["request_id"]).json()["pending"] is True


@pytest.mark.parametrize("owner", [{"run_id": "other"}, {"attempt": 2}])
def test_wait_callback_rejects_other_owner_without_cancelling(
    live_service, wait_client, owner
):
    original = live_service.service.invoke(live_service.invocation())
    assert _poll(wait_client, original["request_id"], **owner).status_code == 409
    assert _poll(wait_client, original["request_id"]).json()["status"] == "pending"
    assert len(live_service.published) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"run_id": "run", "attempt": 1, "url": "http://external.test/"},
        {"run_id": "run", "attempt": 1, "request_id": "lreq-000000000000"},
        {"run_id": "run", "attempt": True},
        {"run_id": "run", "attempt": "1"},
        {"run_id": "run", "attempt": 0},
        {"run_id": "x" * 257, "attempt": 1},
        {"run_id": "bad run", "attempt": 1},
    ],
)
def test_wait_callback_body_is_strict(live_service, wait_client, body):
    original = live_service.service.invoke(live_service.invocation())
    response = wait_client.post(
        f"/internal/dispatcher/tool-waits/{original['request_id']}", json=body
    )
    assert response.status_code == 422


def test_wait_unknown_restart_and_invalid_request_id(live_service, wait_client):
    assert _poll(wait_client, "lreq-000000000000").status_code == 404
    assert _poll(wait_client, "invalid").status_code == 422
    original = live_service.service.invoke(live_service.invocation())
    login_requests._requests.clear()  # A process restart loses the local registry.
    assert live_service.service.invoke(live_service.invocation()) == original
    assert _poll(wait_client, original["request_id"]).status_code == 404
    assert len(live_service.published) == 1


def test_wait_expiry_is_final_not_login_success(live_service, wait_client, monkeypatch):
    original = live_service.service.invoke(live_service.invocation())
    monkeypatch.setattr(login_requests.time, "time", lambda: original["expires_at"])
    response = _poll(wait_client, original["request_id"])
    assert response.status_code == 200
    assert response.json()["status"] == "expired" and not response.json()["pending"]
    assert "_dispatcher_wait" not in response.json()
    assert live_service.service.invoke(live_service.invocation()) == original
    assert len(live_service.published) == 1


@pytest.mark.parametrize(
    "invalid",
    [
        "paused",
        "completed",
        "failed",
        "cancelled",
        "obsolete",
        "no-runtime",
    ],
)
def test_wait_business_authorization_cancels_only_owned_request(
    live_service, wait_client, monkeypatch, invalid
):
    from cyber_agent.core.projects.models import ProjectStatus

    state = live_service
    original = state.service.invoke(state.invocation())
    other = login_requests.create("project-default", "other", run_id="other", attempt=1)
    if invalid in {"paused", "completed", "failed"}:
        state.project.status = ProjectStatus(invalid)
    elif invalid == "cancelled":
        state.run.status = "cancelled"
    elif invalid == "obsolete":
        state.scenario.run_is_active = lambda *a: False
    else:
        state.run.context = {}
    response = _poll(wait_client, original["request_id"])
    assert response.status_code == 409
    assert login_requests.status(original["request_id"])["status"] == "cancelled"
    assert login_requests.status(other["request_id"])["status"] == "pending"
    assert len(state.published) == 1


@pytest.mark.parametrize(
    "mutation", ["goal", "intent-owner", "intent-concluded", "phase"]
)
def test_wait_uses_current_sqlite_goal_intent_ownership(
    live_service, wait_client, monkeypatch, mutation
):
    from sqlalchemy import insert, update

    from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

    state = live_service
    metadata = MetaData()
    for source in (repository.aggregate, repository.intents):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(state.engine)
    state.run.context["goal_id"] = "g001"
    state.run.task_kind, state.run.work_ref = "execute", "i001"
    state.project.require_capability = lambda *a: None
    monkeypatch.setattr(repository, "get_project", lambda *a, **kw: state.project)
    state.scenario.run_is_active = lambda *args: InvestigationScenario.run_is_active(
        None, *args
    )
    with state.engine.begin() as conn:
        conn.execute(
            insert(repository.aggregate).values(
                project_id="project", phase="solving", active_goal_id="g001"
            )
        )
        conn.execute(
            insert(repository.intents).values(
                project_id="project", id="i001", claimed_run_id="run", concluded_at=None
            )
        )
    original = state.service.invoke(state.invocation())
    assert _poll(wait_client, original["request_id"]).json()["status"] == "pending"
    with state.engine.begin() as conn:
        if mutation == "goal":
            conn.execute(update(repository.aggregate).values(active_goal_id="g002"))
        elif mutation == "phase":
            conn.execute(update(repository.aggregate).values(phase="closed"))
        elif mutation == "intent-owner":
            conn.execute(
                update(repository.intents).values(claimed_run_id="another-run")
            )
        else:
            from cyber_agent.persistence.database import utc_now

            conn.execute(update(repository.intents).values(concluded_at=utc_now()))
    response = _poll(wait_client, original["request_id"])
    assert response.status_code == 409 and "obsolete" in response.text
    assert login_requests.status(original["request_id"])["status"] == "cancelled"
    assert len(state.published) == 1


def test_wait_cancel_is_final_and_business_pause_releases_human(
    live_service, wait_client
):
    from cyber_agent.core.projects.models import ProjectStatus

    state = live_service
    original = state.service.invoke(state.invocation())
    sid = state.session_id(original["request_id"])
    assert state.client.human is True
    state.project.status = ProjectStatus.PAUSED
    assert _poll(wait_client, original["request_id"]).status_code == 409
    assert state.manager._sessions[sid].human is False
    state.project.status = ProjectStatus.ACTIVE
    final = _poll(wait_client, original["request_id"])
    assert final.status_code == 200
    assert final.json()["status"] == "cancelled" and not final.json()["pending"]
    assert state.service.invoke(state.invocation()) == original


def test_account_metadata_does_not_request_human_or_open_browser(live_service):
    state = live_service
    response = state.service.invoke(state.invocation(action="account"))
    assert response["configured"] is False
    assert state.client.calls == [] and state.published == []


def test_account_metadata_names_the_mailbox_for_the_mail_skill(live_service, monkeypatch, tmp_path):
    """dast-ops-mail-inbox filters by the full address; the other contacts stay masked."""
    from cyber_agent.scenarios.investigation.dast import accounts as project_accounts

    state = live_service
    monkeypatch.setenv("CYBER_AGENT_ACCOUNT_KEY_FILE", str(tmp_path / "account.key"))
    with state.engine.begin() as conn:
        project_accounts.configure(
            conn, state.project.id, "A",
            project_accounts.AccountSettings(phone="13800001234", email="researcher-a@relay.example.test"),
            "https://app.test",
        )
    response = state.service.invoke(state.invocation(action="account"))
    assert response["mailbox"] == "researcher-a@relay.example.test"
    assert response["email_masked"] == "r***@relay.example.test"
    assert "13800001234" not in str(response)


def test_private_callback_is_authenticated_and_rejects_inactive_execution(live_service, monkeypatch, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.routes import project_accounts as account_routes
    from cyber_agent.scenarios.investigation.dast import accounts as project_accounts
    from cyber_agent.scenarios.investigation.live_tools import create_router

    state = live_service
    monkeypatch.setenv("CYBER_AGENT_ACCOUNT_KEY_FILE", str(tmp_path / "account.key"))
    monkeypatch.setattr(account_routes, "require_account", lambda *args: state.project)
    with state.engine.begin() as conn:
        project_accounts.configure(conn, state.project.id, "A", project_accounts.AccountSettings(phone="13800001234"), "https://app.test")
    app = FastAPI()
    install_errors(app)
    app.include_router(create_router(lambda: state.service.coordinator, "callback-token", "default"))
    body = {"run_id": "run", "attempt": 1, "account": "A", "site": "https://app.test", "field": "phone"}
    with TestClient(app) as client:
        assert client.post("/internal/dispatcher/account-value", json=body).status_code == 401
        valid = client.post("/internal/dispatcher/account-value", json=body, headers={"Authorization": "Bearer callback-token"})
        assert valid.status_code == 200 and valid.json()["value"] == "13800001234"
        # A fill is always a login: no purpose is accepted, so agents never register.
        for forbidden in ({"purpose": "login"}, {"purpose": "register"}, {"field": "registration_password"}):
            assert client.post("/internal/dispatcher/account-value", json={**body, **forbidden},
                               headers={"Authorization": "Bearer callback-token"}).status_code == 422
        state.run.status = "failed"
        rejected = client.post("/internal/dispatcher/account-value", json=body, headers={"Authorization": "Bearer callback-token"})
        assert rejected.status_code == 409 and "13800001234" not in rejected.text


def test_account_fill_honours_the_skip_of_its_own_site_only(live_service, monkeypatch, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.routes import project_accounts as account_routes
    from cyber_agent.scenarios.investigation import login_availability
    from cyber_agent.scenarios.investigation.dast import accounts as project_accounts
    from cyber_agent.scenarios.investigation.live_tools import create_router

    state = live_service
    monkeypatch.setenv("CYBER_AGENT_ACCOUNT_KEY_FILE", str(tmp_path / "account.key"))
    monkeypatch.setattr(account_routes, "require_account", lambda *args: state.project)
    with state.engine.begin() as conn:
        project_accounts.configure(
            conn, state.project.id, "A", project_accounts.AccountSettings(phone="13800001234"),
            "https://app.test",
        )
    decisions = []
    monkeypatch.setattr(login_availability, "_decisions", lambda conn, project_id: decisions)
    app = FastAPI()
    install_errors(app)
    app.include_router(create_router(lambda: state.service.coordinator, "callback-token", "default"))
    body = {"run_id": "run", "attempt": 1, "account": "A", "site": "https://app.test/login", "field": "phone"}
    headers = {"Authorization": "Bearer callback-token"}
    with TestClient(app) as client:
        # A skip recorded for another site leaves this site's fill alone.
        decisions[:] = [("h1", {"available": False, "site": "https://sso.test"})]
        assert client.post("/internal/dispatcher/account-value", json=body, headers=headers).status_code == 200
        # The skip of this site blocks its fill, matched by origin.
        decisions[:] = [("h2", {"available": False, "site": "https://app.test"})]
        skipped = client.post("/internal/dispatcher/account-value", json=body, headers=headers)
        assert skipped.status_code == 409 and "13800001234" not in skipped.text
        # A decision without a site still covers every site.
        decisions[:] = [("h3", {"available": False})]
        assert client.post("/internal/dispatcher/account-value", json=body, headers=headers).status_code == 409
