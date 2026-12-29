"""Project login decisions use real sqlite Hints and the project browser registry."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import AgentRunSpecV1, ExecutionPolicy
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    create_engine,
    insert,
    select,
    update,
)

from cyber_agent.api.errors import install_errors
from cyber_agent.api.routes import login_browser as browser_routes
from cyber_agent.api.routes import project_login as route
from cyber_agent.core import login_requests
from cyber_agent.core.project_browser import ProjectBrowsers
from cyber_agent.core.projects.models import Project, ProjectStatus, ProjectType
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.projects.service import ProjectService
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import freeze_run
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import login_availability as policy
from cyber_agent.scenarios.investigation.dast import project_browser as login
from tests.unit.login.test_project_browser import Client

A = "proj_" + "a" * 32
B = "proj_" + "b" * 32
OTHER = "proj_" + "c" * 32


@pytest.fixture
def world(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'project-login.db'}")
    metadata = MetaData()
    for source in (
        t.projects,
        t.project_runs,
        t.investigation_projects,
        t.investigation_hints,
        t.login_profiles,
        t.investigation_planning_events,
        t.investigation_dast_entries,
        t.investigation_dast_identities,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_intercept_rules,
        t.investigation_project_scopes,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(
                    column.name,
                    kind,
                    primary_key=column.primary_key,
                    nullable=True,
                    server_default=(
                        "0" if column.name in {"event_count", "operator_attended"} else None
                    ),
                )
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    state = SimpleNamespace(fail_commit=False)

    @contextmanager
    def connection():
        with engine.connect() as conn:
            conn.info["cyber_agent_namespace"] = "default"
            yield conn

    @contextmanager
    def transaction():
        with engine.begin() as conn:
            conn.info["cyber_agent_namespace"] = "default"
            yield conn
            if state.fail_commit:
                raise RuntimeError("commit failed")

    database = SimpleNamespace(connection=connection, transaction=transaction)
    scenarios = SimpleNamespace(require_writable=lambda *args: None)
    state.container = SimpleNamespace(database=database, scenarios=scenarios)
    state.container.projects = ProjectService(database, scenarios)
    state.engine = engine
    now = datetime.now(UTC)
    state.runs = {}
    with transaction() as conn:
        for project_id, namespace in [(A, "default"), (B, "default"), (OTHER, "other")]:
            conn.info["cyber_agent_namespace"] = namespace
            project = Project(
                id=project_id,
                project_type=ProjectType.DAST,
                title=project_id,
                status=ProjectStatus.ACTIVE,
                created_at=now,
                updated_at=now,
            )
            insert_project(conn, project)
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=project_id,
                    phase="solving",
                    active_goal_id="g001",
                    next_hint_no=1,
                    frontier_revision=0,
                )
            )
            for number in [1, 2]:
                run_id = f"{project_id}/execute/i00{number}"
                spec = AgentRunSpecV1.create(
                    run_id=run_id,
                    correlation={
                        "project_id": project_id,
                        "scenario": "dast",
                        "task_kind": "execute",
                        "work_item_id": f"i00{number}",
                    },
                    worker_profile="pi-primary",
                    runtime={
                        "kind": "docker",
                        "profile": "poc-local",
                        "environment_key": project_id,
                    },
                    prompt={"text": "Investigate", "agents_md": "Fixture"},
                    result_tools=[
                        {
                            "name": "finish_intent",
                            "description": "Finish",
                            "input_schema": {"type": "object"},
                        }
                    ],
                )
                state.runs[(project_id, number)] = freeze_run(
                    conn, project, RunDraft(spec=spec)
                )
    manager = ProjectBrowsers(lambda _config: Client())
    # The app wires the DAST handback policy; the route relies on it.
    manager.handback_finalizer = lambda session, receipt: login.finish_project_handback(
        state.container.database, state.container.projects.locks, session, receipt, manager,
    )
    monkeypatch.setattr(route, "project_browsers", manager)
    monkeypatch.setattr(login, "browsers", manager)
    monkeypatch.setattr(manager, "screenshot", Mock(return_value={"image": "fixture"}))
    login_requests._requests.clear()
    state.manager = manager
    state.sids = {}

    def pending(project_id=A, number=1, *, session_id=None, active=True):
        run = state.runs[(project_id, number)]
        if session_id:
            # Labels stand for the generated pb- ids of a taken-over Worker page.
            session = manager.ensure(None, project_id, run.run_id, 1)
            state.sids[session_id] = session.id
            request = manager.request_human(session, "Need login")
            if active and request["created"]:
                manager.activate(session, request)
                login_requests.activate(request["request_id"])
        else:
            request = login_requests.create(
                "scope", "Need account", run_id=run.run_id, active=active
            )
        return request

    state.pending = pending
    app = FastAPI()
    install_errors(app)
    app.state.services = state.container
    app.include_router(route.router)
    app.include_router(browser_routes.router)
    with TestClient(app, raise_server_exceptions=False) as client:
        state.client = client
        yield state

    login_requests._requests.clear()
    engine.dispose()


def test_dismiss_cancels_only_this_request_without_a_no_account_decision(world):
    request = world.pending(A, session_id="a-session")
    same_project = world.pending(A, 2)
    other_project = world.pending(B, session_id="b-session")
    sid = world.sids["a-session"]
    response = world.client.post(
        f"/api/login-browser/{sid}/human", json={"action": "dismiss"}
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "cancelled"
    assert result["reason"] == "operator_cancelled"
    assert result["handed_back"] is False
    assert login_requests.status(request["request_id"])["reason"] == result["reason"]
    assert result["cleanup_pending"] is True
    assert login_requests.status(same_project["request_id"])["pending"]
    assert login_requests.status(other_project["request_id"])["pending"]
    with world.container.database.connection() as conn:
        assert policy.decision(conn, A)["available"] is None
        assert conn.execute(select(t.investigation_hints)).first() is None
    repeated = world.client.post(
        f"/api/projects/{A}/login/{sid}/human", json={"action": "dismiss"}
    )
    assert repeated.status_code == 200 and repeated.json() == result


def test_single_session_remains_observable_after_run_finishes(world):
    request = world.pending(A, session_id="finished")
    sid = world.sids["finished"]
    done = world.client.post(
        f"/api/login-browser/{sid}/human", json={"action": "done"}
    )
    assert done.status_code == 200 and done.json()["handed_back"] is True
    with world.container.database.transaction() as conn:
        conn.execute(
            update(t.project_runs)
            .where(t.project_runs.c.run_id == request["run_id"])
            .values(status="succeeded")
        )
    assert world.client.get("/api/login-browser").json() == []
    response = world.client.get(f"/api/login-browser/{sid}")
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["project_id"] == A
    assert response.json()["takeover_status"] == "handed_back"


def test_single_session_read_checks_namespace_and_origin(world):
    world.pending(OTHER, session_id="other")
    assert world.client.get(
        f"/api/login-browser/{world.sids['other']}"
    ).status_code == 404
    world.pending(A, session_id="own")
    assert world.client.get(
        f"/api/login-browser/{world.sids['own']}",
        headers={"Origin": "https://other.test"},
    ).status_code == 403


def test_done_replays_completed_receipt_after_later_account_decision(world):
    world.pending(A, session_id="completed")
    sid = world.sids["completed"]
    first = world.client.post(
        f"/api/login-browser/{sid}/human", json={"action": "done"}
    )
    assert first.status_code == 200 and first.json()["handed_back"]
    other = world.pending(A, 2)
    skipped = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": False, "request_id": other["request_id"]},
    )
    assert skipped.status_code == 200
    repeated = world.client.post(
        f"/api/login-browser/{sid}/human", json={"action": "done"}
    )
    assert repeated.status_code == 200 and repeated.json()["handed_back"] is True
    assert world.client.get(f"/api/projects/{A}/login").json()["available"] is False


def test_done_releases_project_lock_before_browser_rpc(world, monkeypatch):
    world.pending(A, session_id="done")
    original = world.manager.handback_rpc
    acquired = []

    def handback(session, **kwargs):
        lock = world.container.projects.locks.for_project(A)

        def probe():
            acquired.append(lock.acquire(blocking=False))
            if acquired[-1]:
                lock.release()

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join(2)
        assert acquired == [True]
        return original(session, **kwargs)

    monkeypatch.setattr(world.manager, "handback_rpc", handback)
    response = world.client.post(
        f"/api/login-browser/{world.sids['done']}/human", json={"action": "done"}
    )
    assert response.status_code == 200, response.text
    assert response.json()["handed_back"] is True and acquired == [True]


def test_no_account_committed_during_handback_wins_without_waiting_for_rpc(
    world, monkeypatch
):
    request = world.pending(A, session_id="slow-done")
    entered, proceed = threading.Event(), threading.Event()
    original = world.manager.handback_rpc

    def delayed(session, **kwargs):
        entered.set()
        assert proceed.wait(5)
        return original(session, **kwargs)

    monkeypatch.setattr(world.manager, "handback_rpc", delayed)
    with ThreadPoolExecutor(max_workers=2) as pool:
        done = pool.submit(
            world.client.post,
            f"/api/login-browser/{world.sids['slow-done']}/human",
            json={"action": "done"},
        )
        try:
            assert entered.wait(2)
            skip = pool.submit(
                world.client.post,
                f"/api/projects/{A}/login/availability",
                json={"available": False, "request_id": request["request_id"]},
            ).result(timeout=2)
            assert skip.status_code == 200, skip.text
            assert login_requests.status(request["request_id"])["reason"] == "operator_no_account"
        finally:
            proceed.set()
        response = done.result(timeout=3)
    assert response.status_code == 200, response.text
    assert response.json()["handed_back"] is False
    assert response.json()["reason"] == "operator_no_account"


def test_dismiss_rejects_a_different_projects_session(world):
    request = world.pending(B, session_id="b-session")
    response = world.client.post(
        f"/api/projects/{A}/login/{world.sids['b-session']}/human",
        json={"action": "dismiss"},
    )
    assert response.status_code == 404
    assert login_requests.status(request["request_id"])["pending"]


def test_listing_and_session_routes_are_project_and_namespace_scoped(world):
    world.pending(A, session_id="a-session")
    world.pending(B, session_id="b-session")
    world.pending(OTHER, session_id="other-session")
    world.pending(A, 2)
    body = world.client.get(f"/api/projects/{A}/login").json()
    assert body["available"] is None
    assert [s["session_id"] for s in body["sessions"]] == [world.sids["a-session"]]
    # Credential-center requests are gone; only takeover sessions are listed.
    assert "requests" not in body
    assert {s["session_id"] for s in world.client.get("/api/login-browser").json()} == {
        world.sids["a-session"],
        world.sids["b-session"],
    }
    assert (
        world.client.get(
            f"/api/projects/{A}/login/{world.sids['b-session']}/screenshot"
        ).status_code
        == 404
    )
    assert (
        world.client.post(
            f"/api/projects/{A}/login/{world.sids['b-session']}/human",
            json={"action": "done"},
        ).status_code
        == 404
    )
    assert (
        world.client.get(
            f"/api/login-browser/{world.sids['other-session']}/screenshot"
        ).status_code
        == 404
    )
    assert world.client.get(f"/api/projects/{OTHER}/login").status_code == 404


def test_no_account_persists_for_project_and_cancels_other_runs_after_commit(world):
    first = world.pending(A, session_id="login-a")
    inactive = world.pending(A, 2, active=False)
    other = world.pending(B)
    result = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": False, "session_id": world.sids["login-a"]},
    )
    assert result.status_code == 200, result.text
    assert result.json()["available"] is False and result.json()["handed_back"] is False
    for item in [first, inactive]:
        receipt = login_requests.status(item["request_id"])
        assert (
            receipt["status"] == "cancelled"
            and receipt["reason"] == "operator_no_account"
        )
    assert login_requests.status(other["request_id"])["pending"]
    # The Worker keeps its page; only human control is handed back.
    assert not any(session.human for session in world.manager._sessions.values())
    with world.container.database.connection() as conn:
        current = policy.decision(conn, A)
        assert current["available"] is False
        assert (
            conn.execute(
                select(t.investigation_planning_events.c.source_kind)
            ).scalar_one()
            == "hint"
        )
    assert world.client.get(f"/api/projects/{A}/login").json()["available"] is False
    # A later Run cannot bypass the decision.
    later = SimpleNamespace(
        run_id=world.runs[(A, 2)].run_id,
        spec=SimpleNamespace(execution=SimpleNamespace(browser_access="project")),
    )
    sessions_before = dict(world.manager._sessions)
    with world.container.database.connection() as conn:
        receipt = login.handle_live_tool(
            conn,
            SimpleNamespace(id=A),
            later,
            SimpleNamespace(
                tool_name="browser_login",
                attempt=1,
                arguments={"action": "request_credential"},
            ),
            SimpleNamespace(config=None),
        )
    assert receipt["status"] == "unavailable" and receipt["pending"] is False
    restored = world.client.post(
        f"/api/projects/{A}/login/availability", json={"available": True}
    )
    assert restored.status_code == 200 and restored.json()["available"] is True
    # Restoration records a decision, but does not start a Run or browser.
    assert world.manager._sessions == sessions_before
    assert login_requests.status(first["request_id"])["status"] == "cancelled"


def test_publishing_a_cancelled_deferred_request_keeps_it_cancelled(world):
    visible = world.pending(A, session_id="visible")
    inactive = world.pending(A, 2, active=False)
    result = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": False, "request_id": visible["request_id"]},
    )
    assert result.status_code == 200
    login._publish_request(inactive, login_requests)
    assert (
        login_requests.status(inactive["request_id"])["reason"] == "operator_no_account"
    )


def test_decision_rollback_does_not_cancel_or_close_session(world):
    item = world.pending(A, session_id="still-pending")
    world.fail_commit = True
    result = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": False, "session_id": world.sids["still-pending"]},
    )
    assert result.status_code == 500
    assert login_requests.status(item["request_id"])["pending"]
    assert world.manager._sessions[world.sids["still-pending"]].human is True
    with world.container.database.connection() as conn:
        assert policy.decision(conn, A)["available"] is None


def test_no_account_blocks_handback_even_before_local_cancel_finishes(
    world, monkeypatch
):
    item = world.pending(A, session_id="pending")
    with world.container.projects.mutation(A, capability="fact_graph") as (conn, _):
        policy.record_decision(conn, A, False)
    response = world.client.post(
        f"/api/projects/{A}/login/{world.sids['pending']}/human",
        json={"action": "done"},
    )
    assert response.status_code == 409
    assert login_requests.status(item["request_id"])["pending"]


@pytest.mark.parametrize("path_action", [("human", "cancel"), ("human", "no_account")])
def test_console_cancel_is_explicit_no_account(world, path_action):
    world.pending(A, session_id="console")
    response = world.client.post(
        f"/api/login-browser/{world.sids['console']}/human",
        json={"action": path_action[1]},
    )
    assert (
        response.status_code == 200
        and response.json()["reason"] == "operator_no_account"
    )
    assert world.client.get(f"/api/projects/{A}/login").json()["available"] is False


ENTRY = "https://entry.example"
SSO = "https://sso.example"


def _entry(world, project_id=A):
    with world.container.database.transaction() as conn:
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=project_id, entry_url=ENTRY + "/home"
            )
        )


def test_no_account_is_recorded_for_the_request_site_only(world):
    _entry(world)
    sso = world.pending(A, session_id="sso")
    world.manager.get_session(world.sids["sso"]).expected_site = SSO
    entry = world.pending(A, 2, session_id="entry")  # names no site: the entry
    result = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": False, "session_id": world.sids["sso"]},
    )
    assert result.status_code == 200, result.text
    assert result.json()["site"] == SSO
    assert login_requests.status(sso["request_id"])["reason"] == "operator_no_account"
    # The request about another site keeps waiting for the user.
    assert login_requests.status(entry["request_id"])["pending"]
    state = world.client.get(f"/api/projects/{A}/login").json()
    assert state["available"] is None and state["skipped_sites"] == [SSO]
    with world.container.database.connection() as conn:
        skipped = policy.unavailable(conn, A, SSO)
        assert skipped["site"] == SSO and SSO in skipped["note"]
        assert policy.unavailable(conn, A, ENTRY) is None
        assert policy.unavailable(conn, A) is None
    retry = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": True, "site": SSO + "/login"},
    )
    assert retry.status_code == 200 and retry.json()["site"] == SSO
    assert world.client.get(f"/api/projects/{A}/login").json()["skipped_sites"] == []


def test_request_without_a_site_is_about_the_entry_site(world):
    _entry(world)
    with world.container.database.transaction() as conn:
        conn.execute(update(t.investigation_projects).values(account_a_state="expected"))
    world.pending(A, session_id="entry")
    world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": False, "session_id": world.sids["entry"]},
    )
    later = SimpleNamespace(
        run_id=world.runs[(A, 2)].run_id,
        spec=SimpleNamespace(execution=SimpleNamespace(browser_access="project")),
    )

    def request(**arguments):
        with world.container.database.connection() as conn:
            return login.handle_live_tool(
                conn,
                SimpleNamespace(id=A),
                later,
                SimpleNamespace(
                    tool_name="browser_login",
                    attempt=1,
                    arguments={"action": "request_credential", **arguments},
                ),
                SimpleNamespace(config=None),
            )

    for arguments in ({}, {"site": ENTRY + "/login"}):
        receipt = request(**arguments)
        assert receipt["status"] == "unavailable" and receipt["site"] == ENTRY
    assert request(site=SSO)["status"] == "pending"
    # A project-wide retry clears every skipped site.
    world.client.post(f"/api/projects/{A}/login/availability", json={"available": True})
    assert world.client.get(f"/api/projects/{A}/login").json()["skipped_sites"] == []


def test_project_wide_decisions_cover_every_site(world):
    with world.container.database.transaction() as conn:
        policy.record_decision(conn, A, False)  # recorded before sites existed
        assert policy.unavailable(conn, A, SSO)["site"] is None
        policy.record_decision(conn, A, True, SSO)
        assert policy.unavailable(conn, A, SSO) is None
        assert policy.unavailable(conn, A, ENTRY)["note"] == policy.SKIP_NOTE
        assert policy.skipped_sites(conn, A) == []


def test_plain_close_and_expiry_do_not_record_no_account(world, monkeypatch):
    first = world.pending(A, session_id="close")
    world.manager.close(world.sids["close"])
    assert "reason" not in login_requests.status(first["request_id"])
    second = world.pending(A, 2)
    login_requests._requests[second["request_id"]]["expires_at"] = 0
    assert login_requests.status(second["request_id"])["status"] == "expired"
    assert world.client.get(f"/api/projects/{A}/login").json()["available"] is None


def test_availability_rejects_other_project_and_cross_origin(world):
    item = world.pending(B)
    response = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": False, "request_id": item["request_id"]},
    )
    assert response.status_code == 404
    response = world.client.post(
        f"/api/projects/{A}/login/availability",
        json={"available": True},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert (
        world.client.post(
            f"/api/projects/{A}/login/availability", json={"available": False}
        ).status_code
        == 422
    )


@pytest.mark.parametrize(
    "mode,accounts", [("none", []), ("single", ["A"]), ("dual", ["A", "B"])]
)
def test_login_offers_only_accounts_provided_at_creation(world, mode, accounts):
    with world.engine.begin() as conn:
        conn.execute(
            t.investigation_projects.update()
            .where(t.investigation_projects.c.project_id == A)
            .values(**policy.account_states(mode))
        )
    body = world.client.get(f"/api/projects/{A}/login").json()
    assert body["accounts"] == accounts and body["can_prepare"] is bool(accounts)
    for account in {"A", "B"} - set(accounts):
        response = world.client.post(
            f"/api/projects/{A}/login/prepare", json={"account": account}
        )
        assert response.status_code == 409
        assert f"未提供账号 {account}" in response.text
    assert world.manager.list_sessions() == []


def enable_project_browser(world):
    runtime = {
        "kind": "docker",
        "profile": "poc-local",
        "environment_key": f"cyber-agent/{A}",
    }
    with world.container.database.transaction() as conn:
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == A)
            .values(
                runtime_spec_json=runtime,
                **policy.account_states("dual"),
            )
        )
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=A, entry_url="https://app.test/", entry_host="app.test"
            )
        )
    world.container.scenarios.get = lambda _type: SimpleNamespace(config="dast")
    return runtime


def test_prepare_calls_the_worker_outside_the_project_lock(world, monkeypatch):
    enable_project_browser(world)
    lock = world.container.projects.locks.for_project(A)
    calls = []
    original_begin = world.manager.begin_prepare

    def lock_is_free():
        free = []
        probe = threading.Thread(
            target=lambda: free.append(lock.acquire(blocking=False) and not lock.release())
        )
        probe.start()
        probe.join()
        return free

    def begin(config, project_id, account, runtime_pin, entry_url):
        free = lock_is_free()
        assert free == [False]
        calls.append((config, project_id, account, runtime_pin["environment_key"], entry_url, free))
        return original_begin(config, project_id, account, runtime_pin, entry_url)

    def prepare_rpc(session):
        assert lock_is_free() == [True]
        assert login_requests.status(session.request_id)["pending"]
        return {"session_id": session.id, "account": session.account}

    monkeypatch.setattr(world.manager, "begin_prepare", begin)
    monkeypatch.setattr(world.manager, "prepare_rpc", prepare_rpc)
    response = world.client.post(
        f"/api/projects/{A}/login/prepare", json={"account": "B"}
    )
    assert response.status_code == 200, response.text
    assert response.json()["session_id"].startswith("pb-")
    assert response.json()["account"] == "B"
    assert calls == [("dast", A, "B", f"cyber-agent/{A}", "https://app.test/", [False])]


def test_no_account_cancels_registered_prepare_before_first_rpc(world, monkeypatch):
    enable_project_browser(world)
    entered, proceed = threading.Event(), threading.Event()
    sessions = []
    original = world.manager.prepare_rpc

    def delayed(session):
        sessions.append(session)
        entered.set()
        assert proceed.wait(5)
        return original(session)

    monkeypatch.setattr(world.manager, "prepare_rpc", delayed)
    monkeypatch.setattr(
        world.manager, "_client_factory",
        lambda _: pytest.fail("cancelled preparation must not claim a browser"),
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        preparing = pool.submit(
            world.client.post, f"/api/projects/{A}/login/prepare", json={"account": "A"}
        )
        try:
            assert entered.wait(2)
            session = sessions[0]
            skipped = pool.submit(
                world.client.post, f"/api/projects/{A}/login/availability",
                json={"available": False, "session_id": session.id},
            ).result(timeout=2)
            assert skipped.status_code == 200, skipped.text
        finally:
            proceed.set()
        response = preparing.result(timeout=3)
    assert response.status_code == 200, response.text
    assert response.json()["human"] is False
    view = world.client.get(f"/api/login-browser/{session.id}").json()
    assert view["takeover_reason"] == "operator_no_account"
    assert not view["human"] and not view["cleanup_pending"]


@pytest.mark.parametrize("accounts", [[], ["A"], ["A", "B"]])
def test_new_identity_policy_uses_entry_and_configured_accounts_without_browser_slot(world, accounts):
    from cyber_agent.scenarios.investigation import browser_policy

    with world.container.database.transaction() as conn:
        conn.execute(update(t.investigation_projects).where(t.investigation_projects.c.project_id == A).values(
            account_a_state="expected" if "A" in accounts else "none",
            account_b_state="expected" if "B" in accounts else "none"))
        conn.execute(insert(t.investigation_dast_entries).values(project_id=A, entry_url="https://fixture.test/login"))
        identity = browser_policy.identity_sessions(conn, A, {"requires_browser": True})
    assert identity == ({"site": "https://fixture.test", "accounts": accounts} if accounts else None)
    assert browser_policy.access_for("execute", {"requires_browser": False}) == "none"
    execution = ExecutionPolicy(browser_access="none", identity_sessions=identity)
    assert (execution.identity_sessions.accounts if accounts else execution.identity_sessions) == (accounts or None)
    assert browser_policy.identity_sessions(None, A, {"requires_browser": True}) is None


@pytest.mark.parametrize("url, configured, expected_status", [
    ("https://fixture.test/me", True, 200),
    ("https://FIXTURE.test:443/me", True, 200),
    ("https://other.test/me", True, 422),
    ("http://fixture.test/me", True, 422),
    ("https://user:pw@fixture.test/me", True, 422),
    ("https://fixture.test/me", False, 409),
])
def test_publish_identity_uses_existing_takeover_and_enforces_project_origin(world, monkeypatch, url, configured, expected_status):
    world.pending(A, session_id="publisher")
    sid = world.sids["publisher"]
    with world.container.database.transaction() as conn:
        conn.execute(update(t.investigation_projects).where(t.investigation_projects.c.project_id == A).values(
            account_a_state="expected" if configured else "none"))
        conn.execute(insert(t.investigation_dast_entries).values(project_id=A, entry_url="https://fixture.test/login"))
    publish = Mock(return_value={"account": "A", "version": "reference-only", "http_portable": True})
    monkeypatch.setattr(world.manager, "human_action", publish)
    response = world.client.post(f"/api/login-browser/{sid}/human", json={
        "action": "publish_identity", "text": json.dumps({"url": url, "pointer": "/user", "expected": "alice"})})
    assert response.status_code == expected_status, response.text
    with world.container.database.connection() as conn:
        rows = conn.execute(select(t.investigation_dast_identities)).mappings().all()
    if expected_status == 200:
        assert response.json()["version"] == "reference-only"
        assert publish.call_args.args == (sid, "publish_identity")
        # Only the reference is kept: no baseline value, cookie or token.
        assert [(r["project_id"], r["account"], r["site"], r["published_version"], bool(r["http_portable"]))
                for r in rows] == [(A, "A", "https://fixture.test", "reference-only", True)]
        assert "alice" not in str(rows)
    else:
        publish.assert_not_called()
        assert rows == []


@pytest.mark.parametrize("text", [
    json.dumps({"url": 123, "pointer": "/user", "expected": "alice"}),
    "not json",
    json.dumps(["url"]),
    json.dumps({"pointer": "/user", "expected": "alice"}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "user", "expected": "alice"}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/" + "p" * 256, "expected": "alice"}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/user", "expected": 7}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/user", "expected": "e" * 257}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/user", "expected": "a", "extra": 1}),
    json.dumps({"url": "https://other.test/me", "pointer": "/user", "expected": "alice"}),
    json.dumps({"url": "https://u:p@fixture.test/me", "pointer": "/user", "expected": "alice"}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/u", "expected": "a", "bearer": {"storage": "cookie", "key": "t"}}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/u", "expected": "a", "bearer": {"storage": "local", "key": "k" * 257}}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/u", "expected": "a", "bearer": {"storage": "local"}}),
    json.dumps({"url": "https://fixture.test/me", "pointer": "/u", "expected": "a", "bearer": "token"}),
])
def test_publish_identity_rejects_malformed_baseline_with_422(world, monkeypatch, text):
    world.pending(A, session_id="publisher")
    sid = world.sids["publisher"]
    with world.container.database.transaction() as conn:
        conn.execute(update(t.investigation_projects).where(t.investigation_projects.c.project_id == A).values(
            account_a_state="expected"))
        conn.execute(insert(t.investigation_dast_entries).values(project_id=A, entry_url="https://fixture.test/login"))
    publish = Mock()
    monkeypatch.setattr(world.manager, "human_action", publish)
    response = world.client.post(f"/api/login-browser/{sid}/human", json={"action": "publish_identity", "text": text})
    assert response.status_code == 422, response.text
    publish.assert_not_called()


def test_publish_identity_without_an_entry_row_is_a_409_not_a_500(world, monkeypatch):
    world.pending(A, session_id="publisher")
    sid = world.sids["publisher"]
    with world.container.database.transaction() as conn:
        conn.execute(update(t.investigation_projects).where(t.investigation_projects.c.project_id == A).values(
            account_a_state="expected"))
    publish = Mock()
    monkeypatch.setattr(world.manager, "human_action", publish)
    response = world.client.post(f"/api/login-browser/{sid}/human", json={
        "action": "publish_identity",
        "text": json.dumps({"url": "https://fixture.test/me", "pointer": "/user", "expected": "alice"})})
    assert response.status_code == 409, response.text
    publish.assert_not_called()


def test_publish_identity_supports_graphql_html_role_assertions_and_step_account_scoping(world, monkeypatch, tmp_path):
    from cyber_agent.scenarios.investigation import browser_policy
    from cyber_agent.scenarios.investigation.dast import accounts as dast_accounts

    monkeypatch.setenv("CYBER_AGENT_ACCOUNT_KEY_FILE", str(tmp_path / "acct.key"))
    world.pending(A, session_id="publisher")
    sid = world.sids["publisher"]
    with world.container.database.transaction() as conn:
        conn.execute(update(t.investigation_projects).where(t.investigation_projects.c.project_id == A).values(
            account_a_state="expected", account_b_state="expected"))
        conn.execute(insert(t.investigation_dast_entries).values(project_id=A, entry_url="https://app.fixture.test/login"))
        dast_accounts.configure(
            conn,
            A,
            "A",
            dast_accounts.AccountSettings(
                email="alice@fixture.test",
                allowed_sites=["https://auth.fixture.test"],
            ),
            "https://app.fixture.test",
        )
    publish = Mock(side_effect=[
        {"account": "A", "version": "v-gql", "http_portable": True},
        {"account": "A", "version": "v-html", "browser_portable": True},
    ])
    monkeypatch.setattr(world.manager, "human_action", publish)

    bad_mutation = world.client.post(f"/api/login-browser/{sid}/human", json={
        "action": "publish_identity",
        "text": json.dumps({
            "kind": "graphql_post",
            "url": "https://app.fixture.test/v1/graphql",
            "query": "mutation { updateUserRole(id: \"1\", role: \"member\") { id } }",
            "pointer": "/data/updateUserRole/id",
            "expected": "1",
        }),
    })
    assert bad_mutation.status_code == 422

    ok_gql = world.client.post(f"/api/login-browser/{sid}/human", json={
        "action": "publish_identity",
        "text": json.dumps({
            "kind": "graphql_post",
            "url": "https://app.fixture.test/v1/graphql",
            "query": "query { me { id role } }",
            "pointer": "/data/me/id",
            "expected": "u-alice",
            "role_pointer": "/data/me/role",
            "expected_role": "owner",
        }),
    })
    assert ok_gql.status_code == 200, ok_gql.text

    ok_html = world.client.post(f"/api/login-browser/{sid}/human", json={
        "action": "publish_identity",
        "text": json.dumps({
            "kind": "html_text",
            "url": "https://auth.fixture.test/profile",
            "expected": "alice@fixture.test",
            "expected_role": "Owner",
        }),
    })
    assert ok_html.status_code == 200, ok_html.text

    with world.container.database.connection() as conn:
        full_policy = browser_policy.identity_sessions(conn, A, {"requires_browser": False})
        scoped_a = browser_policy.identity_sessions(
            conn, A, {"requires_browser": False, "execution_json": {"accounts": ["A"]}}
        )
        scoped_b = browser_policy.identity_sessions(
            conn, A, {"requires_browser": False, "execution_json": {"accounts": ["B"]}}
        )
    assert full_policy == {
        "site": "https://app.fixture.test",
        "sites": ["https://app.fixture.test", "https://auth.fixture.test"],
        "accounts": ["A", "B"],
    }
    assert scoped_a == {
        "site": "https://app.fixture.test",
        "sites": ["https://app.fixture.test", "https://auth.fixture.test"],
        "accounts": ["A"],
    }
    assert scoped_b == {
        "site": "https://app.fixture.test",
        "accounts": ["B"],
    }
