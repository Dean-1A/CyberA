"""Unit tests for P3-C3: Managed OOB Correlation Service & Live Tools."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    insert,
    select,
)
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

from cyber_agent.core.errors import InvalidInput, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import oob_service
from cyber_agent.scenarios.investigation import repository as repo

PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32

MIRRORED = (
    t.projects,
    t.investigation_projects,
    t.investigation_goals,
    t.investigation_intents,
    t.investigation_planning_events,
    t.investigation_oob_probes,
)


@pytest.fixture
def engine():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    for source in MIRRORED:
        columns, constraints = [], []
        for col in source.c:
            kind = Integer() if col.name == "pk_id" else col.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(
                    col.name,
                    kind,
                    primary_key=col.primary_key,
                    nullable=True,
                    server_default=col.server_default.arg if col.server_default else None,
                )
            )
        for constraint in source.constraints:
            if isinstance(constraint, UniqueConstraint):
                constraints.append(
                    UniqueConstraint(
                        *[c.name for c in constraint.columns],
                        name=constraint.name,
                    )
                )
        Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(eng)

    now = datetime.now(UTC)
    with eng.begin() as conn:
        for pid in (PROJECT_A, PROJECT_B):
            conn.execute(
                insert(t.projects).values(
                    id=pid,
                    namespace="default",
                    project_type="dast",
                    title="DAST OOB Test",
                    status="active",
                    execution_seconds=0,
                    created_at=now,
                    updated_at=now,
                )
            )
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=pid,
                    phase="solving",
                    runtime_version=0,
                    active_goal_id="g001",
                    origin_description="OOB test origin",
                    frontier_revision=1,
                    asset_revision=0,
                    next_reason_at=None,
                )
            )
    return eng


def test_allocate_oob_token_is_unpredictable_and_bound(engine):
    with engine.begin() as conn:
        first = oob_service.allocate_oob_token(
            conn,
            PROJECT_A,
            step_id="i001",
            run_id="run-001",
            protocol="http",
            note="blind SSRF webhook",
            base_domain="oob.internal",
        )
        second = oob_service.allocate_oob_token(
            conn,
            PROJECT_A,
            step_id="i001",
            run_id="run-001",
            protocol="dns",
            base_domain="oob.internal",
        )

    assert first["token"] != second["token"]
    assert len(first["token"]) == 24
    assert first["probe_id"] != second["probe_id"]
    assert first["callback_domain"] == f"{first['token']}.oob.internal"
    assert first["callback_url"] == f"http://{first['token']}.oob.internal/{first['token']}"
    assert first["step_id"] == "i001"
    assert second["protocol"] == "dns"

    with engine.begin() as conn:
        with pytest.raises(InvalidInput):
            oob_service.allocate_oob_token(conn, PROJECT_A, protocol="ftp")
        with pytest.raises(InvalidInput):
            oob_service.allocate_oob_token(conn, "")


def test_record_oob_interaction_wakes_decide_after_step_closed(engine):
    now = datetime.now(UTC)
    with engine.begin() as conn:
        # Originating Execute Step has ALREADY closed (`concluded_at` set).
        conn.execute(
            insert(t.investigation_intents).values(
                id="i010",
                project_id=PROJECT_A,
                goal_id="g001",
                description="Blind SSRF test step",
                creator="agent",
                created_at=now - timedelta(minutes=5),
                concluded_at=now - timedelta(minutes=1),
            )
        )
        probe = oob_service.allocate_oob_token(
            conn,
            PROJECT_A,
            step_id="i010",
            run_id="run-010",
            protocol="http",
            note="async pdf renderer SSRF",
        )

    # Late OOB callback arrives after Execute Step closed.
    with engine.begin() as conn:
        recorded = oob_service.record_oob_interaction(
            conn,
            probe["token"],
            protocol="http",
            remote_addr="10.0.5.22",
            raw_request=f"GET /{probe['token']} HTTP/1.1\nHost: {probe['callback_domain']}\nUser-Agent: wkhtmltopdf\n\n",
            headers={"Host": probe["callback_domain"], "User-Agent": "wkhtmltopdf"},
            metadata={"method": "GET", "path": f"/{probe['token']}"},
        )
        assert recorded is not None
        assert recorded["recorded"] is True
        assert recorded["callback_count"] == 1
        assert recorded["planning_event_emitted"] is True
        assert recorded["step_id"] == "i010"
        assert len(recorded["interaction"]["proof_sha256"]) == 64

        # Verify frontier_revision bumped and oob_callback planning event wakes Decide.
        rev = conn.execute(
            select(t.investigation_projects.c.frontier_revision).where(
                t.investigation_projects.c.project_id == PROJECT_A
            )
        ).scalar_one()
        assert rev == 2

        triggers = repo.pending_triggers(conn, PROJECT_A, checkpoint_revision=1)
        assert triggers == [{"kind": "oob_callback", "id": probe["probe_id"]}]

        # Second callback increments count and preserves first_callback_at.
        t2 = now + timedelta(seconds=15)
        second = oob_service.record_oob_interaction(
            conn,
            probe["token"],
            protocol="http",
            remote_addr="10.0.5.23",
            raw_request=f"POST /{probe['token']} HTTP/1.1\n\nping",
            received_at=t2,
        )
        assert second is not None
        assert second["callback_count"] == 2
        assert second["first_callback_at"] == recorded["first_callback_at"]
        assert second["last_callback_at"] == t2.isoformat()


def test_cross_project_isolation_and_unknown_token(engine):
    with engine.begin() as conn:
        probe_a = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i001")
        probe_b = oob_service.allocate_oob_token(conn, PROJECT_B, step_id="i002")
        oob_service.record_oob_interaction(
            conn,
            probe_a["token"],
            remote_addr="10.1.1.1",
            raw_request=f"GET /{probe_a['token']} HTTP/1.1\n\n",
        )
        assert oob_service.record_oob_interaction(conn, "deadbeef" * 3) is None

    with engine.begin() as conn:
        # Project A sees its own callback.
        res_a = oob_service.poll_oob_interactions(
            conn, PROJECT_A, probe_id=probe_a["probe_id"]
        )
        assert res_a["total_probes"] == 1
        assert res_a["total_callbacks"] == 1
        assert res_a["probes"][0]["verified"] is True

        # Project B cannot read Project A's probe by probe_id OR by token.
        cross_by_id = oob_service.poll_oob_interactions(
            conn, PROJECT_B, probe_id=probe_a["probe_id"]
        )
        assert cross_by_id["probes"] == []
        assert cross_by_id["total_callbacks"] == 0

        cross_by_tok = oob_service.poll_oob_interactions(
            conn, PROJECT_B, token=probe_a["token"]
        )
        assert cross_by_tok["probes"] == []
        assert cross_by_tok["total_callbacks"] == 0

        # Project B sees only its own un-triggered probe.
        res_b = oob_service.poll_oob_interactions(conn, PROJECT_B)
        assert res_b["total_probes"] == 1
        assert res_b["probes"][0]["probe_id"] == probe_b["probe_id"]
        assert res_b["probes"][0]["verified"] is False


def test_oob_interaction_redacts_sensitive_credentials(engine):
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.supersecretpayload.sig999"
    secret_cookie = "super_secret_sid_value_12345"
    secret_apikey = "sk-live-secret-api-key-98765"

    with engine.begin() as conn:
        probe = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i003")
        raw_req = (
            f"POST /{probe['token']} HTTP/1.1\n"
            f"Host: {probe['callback_domain']}\n"
            f"Authorization: Bearer {secret_jwt}\n"
            f"Cookie: session={secret_cookie}; theme=dark\n"
            f"X-API-Key: {secret_apikey}\n\n"
            f"access_token={secret_jwt}&ok=1"
        )
        res = oob_service.record_oob_interaction(
            conn,
            probe["token"],
            remote_addr="192.0.2.9",
            raw_request=raw_req,
            headers={
                "Host": probe["callback_domain"],
                "Authorization": f"Bearer {secret_jwt}",
                "Cookie": f"session={secret_cookie}; theme=dark",
                "X-API-Key": secret_apikey,
                "User-Agent": "curl/8.0",
            },
            metadata={
                "method": "POST",
                "auth_token": secret_jwt,
                "note": f"Bearer {secret_jwt}",
            },
        )
        assert res is not None
        polled = oob_service.poll_oob_interactions(
            conn, PROJECT_A, probe_id=probe["probe_id"]
        )

    interaction = polled["probes"][0]["interactions"][0]
    serialized = str(interaction)
    assert secret_jwt not in serialized
    assert secret_cookie not in serialized
    assert secret_apikey not in serialized
    assert interaction["headers"]["Authorization"] == "Bearer <redacted>"
    assert "session=<redacted>" in interaction["headers"]["Cookie"]
    assert interaction["headers"]["X-API-Key"] == "<redacted>"
    assert interaction["headers"]["User-Agent"] == "curl/8.0"
    assert interaction["metadata"]["auth_token"] == "<redacted>"


def test_http_oob_collector_captures_path_and_host_callbacks(engine):
    with engine.begin() as conn:
        probe_path = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i004")
        probe_host = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i005")

    def on_callback(token: str, **kwargs):
        with engine.begin() as conn:
            return oob_service.record_oob_interaction(conn, token, **kwargs)

    app = oob_service.create_oob_collector_app(on_callback)
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # 1. Path-based callback `/<token>` with Authorization header that must be redacted.
    r1 = client.post(
        f"/{probe_path['token']}/callback?src=xxe",
        headers={"Authorization": "Bearer leak-me-not-secret"},
        content=b"blind-xxe-hit",
    )
    assert r1.status_code == 200
    assert r1.json() == {"ok": True, "matched": True}

    # 2. Subdomain Host-based callback `Host: <token>.oob.local`.
    r2 = client.get(
        "/ping",
        headers={"Host": f"{probe_host['token']}.oob.local"},
    )
    assert r2.status_code == 200
    assert r2.json() == {"ok": True, "matched": True}

    # 3. Unknown path does not match and leaks nothing.
    r3 = client.get("/robots.txt")
    assert r3.status_code == 200
    assert r3.json() == {"ok": True, "matched": False}

    with engine.begin() as conn:
        polled = oob_service.poll_oob_interactions(conn, PROJECT_A)
    by_id = {p["probe_id"]: p for p in polled["probes"]}
    assert by_id[probe_path["probe_id"]]["callback_count"] == 1
    assert "leak-me-not-secret" not in str(by_id[probe_path["probe_id"]]["interactions"])
    assert by_id[probe_host["probe_id"]]["callback_count"] == 1


def test_oob_live_tool_specs_and_handler(engine):
    names = {spec["name"] for spec in oob_service.OOB_TOOL_SPECS}
    assert names == {"allocate_oob_token", "poll_oob_interactions"}

    with engine.begin() as conn:
        allocated = oob_service.handle_oob_tool(
            conn,
            PROJECT_A,
            "allocate_oob_token",
            {"protocol": "http", "note": "blind rce curl"},
            step_id="i009",
            run_id="run-009",
        )
        assert allocated is not None
        assert allocated["protocol"] == "http"

        oob_service.record_oob_interaction(conn, allocated["token"], remote_addr="10.9.9.9")

        polled = oob_service.handle_oob_tool(
            conn,
            PROJECT_A,
            "poll_oob_interactions",
            {"probe_id": allocated["probe_id"]},
        )
        assert polled is not None
        assert polled["total_callbacks"] == 1

        # Unknown tool returns None.
        assert oob_service.handle_oob_tool(conn, PROJECT_A, "other_tool", {}) is None

        # Disabled flag enforces rollback boundary.
        with pytest.raises(StateConflict, match="disabled"):
            oob_service.handle_oob_tool(
                conn,
                PROJECT_A,
                "allocate_oob_token",
                {"protocol": "http"},
                flags={"oob_callbacks": False},
            )

        # Invalid arguments raise domain InvalidInput.
        with pytest.raises(InvalidInput):
            oob_service.handle_oob_tool(
                conn,
                PROJECT_A,
                "allocate_oob_token",
                {"protocol": "invalid_proto"},
            )


def test_non_ascii_token_and_probe_id_return_empty_safely(engine):
    with engine.begin() as conn:
        probe = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i011")
        assert probe["token"].isascii()

        # Non-ASCII token must return None cleanly instead of raising MySQL 1267.
        assert oob_service.record_oob_interaction(conn, "测试令牌🔥") is None
        assert oob_service.record_oob_interaction(conn, "tok_üñîçødé") is None

        # Non-ASCII probe_id / token / project_id queries return empty cleanly.
        res_probe = oob_service.poll_oob_interactions(conn, PROJECT_A, probe_id="oob_测试")
        assert res_probe["probes"] == []
        assert res_probe["total_probes"] == 0
        assert res_probe["total_callbacks"] == 0

        res_token = oob_service.poll_oob_interactions(conn, PROJECT_A, token="令牌_🔥")
        assert res_token["probes"] == []
        assert res_token["total_callbacks"] == 0

        res_proj = oob_service.poll_oob_interactions(conn, "proj_中文")
        assert res_proj["probes"] == []


def test_sequential_interactions_and_row_locking_order(engine):
    from sqlalchemy.dialects import mysql

    with engine.begin() as conn:
        probe = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i012")

    compiled_locks: list[str] = []
    with engine.begin() as conn:
        orig_execute = conn.execute

        def spy_execute(stmt, *args, **kwargs):
            try:
                sql = str(stmt.compile(dialect=mysql.dialect()))
            except Exception:
                sql = str(stmt)
            if "FOR UPDATE" in sql:
                compiled_locks.append(sql)
            return orig_execute(stmt, *args, **kwargs)

        conn.execute = spy_execute
        try:
            first = oob_service.record_oob_interaction(
                conn,
                probe["token"],
                protocol="http",
                remote_addr="10.0.0.1",
                raw_request=f"GET /{probe['token']}?n=0 HTTP/1.1\n\n",
            )
            assert first is not None and first["callback_count"] == 1
        finally:
            conn.execute = orig_execute

    # Verify canonical MySQL lock order: projects -> investigation_oob_probes -> investigation_projects.
    assert len(compiled_locks) >= 3
    assert "FROM projects" in compiled_locks[0]
    assert "FROM investigation_oob_probes" in compiled_locks[1]
    assert "FROM investigation_projects" in compiled_locks[2]

    # Sequential interactions preserve all callbacks without overwriting prior entries.
    for idx in range(1, 8):
        with engine.begin() as conn:
            res = oob_service.record_oob_interaction(
                conn,
                probe["token"],
                protocol="http",
                remote_addr=f"10.0.0.{idx + 1}",
                raw_request=f"GET /{probe['token']}?n={idx} HTTP/1.1\n\n",
            )
            assert res is not None
            assert res["callback_count"] == idx + 1

    with engine.begin() as conn:
        polled = oob_service.poll_oob_interactions(
            conn, PROJECT_A, probe_id=probe["probe_id"]
        )
    assert polled["total_probes"] == 1
    assert polled["total_callbacks"] == 8
    assert len(polled["probes"][0]["interactions"]) == 8
    assert len({item["interaction_id"] for item in polled["probes"][0]["interactions"]}) == 8


def test_standalone_collector_wires_database_without_import_error(engine, monkeypatch):
    import sys
    import types

    with engine.begin() as conn:
        probe = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i013")

    created_dbs = []
    disposed = []
    captured_apps = []

    class FakeDatabase:
        def __init__(self, url: str, *, namespace: str = "default"):
            self.url = url
            self.namespace = namespace
            created_dbs.append((url, namespace))

        def transaction(self):
            return engine.begin()

        def dispose(self):
            disposed.append(True)

    fake_uvicorn = types.ModuleType("uvicorn")

    def fake_run(app, *, host, port, log_level):
        captured_apps.append((app, host, port, log_level))
        client = TestClient(app)
        resp = client.get(f"/{probe['token']}")
        assert resp.status_code == 200
        assert resp.json() == {"ok": True, "matched": True}

    fake_uvicorn.run = fake_run

    monkeypatch.setenv("CYBER_AGENT_DATABASE_URL", "mysql+pymysql://u:p@127.0.0.1:3306/db")
    monkeypatch.setenv("CYBER_AGENT_NAMESPACE", "prod")
    monkeypatch.setattr("cyber_agent.persistence.database.Database", FakeDatabase)
    monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)
    monkeypatch.setattr(sys, "argv", ["oob_service", "--host", "127.0.0.1", "--port", "19090"])

    oob_service._run_standalone_collector()

    assert created_dbs == [("mysql+pymysql://u:p@127.0.0.1:3306/db", "prod")]
    assert len(captured_apps) == 1
    assert captured_apps[0][1:3] == ("127.0.0.1", 19090)
    assert disposed == [True]

    with engine.begin() as conn:
        polled = oob_service.poll_oob_interactions(
            conn, PROJECT_A, probe_id=probe["probe_id"]
        )
    assert polled["total_callbacks"] == 1


def test_internal_oob_callback_route_on_main_app(engine, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    from cyber_agent import app as app_module
    from cyber_agent.scenarios.investigation import (
        pacing,
        policy_engine,
        request_headers,
    )

    with engine.begin() as conn:
        probe = oob_service.allocate_oob_token(conn, PROJECT_A, step_id="i014")

    republish_calls = []
    monkeypatch.setattr(pacing, "republish", lambda db: None)
    monkeypatch.setattr(request_headers, "republish", lambda db: None)
    monkeypatch.setattr(
        policy_engine,
        "republish_gateway_policies",
        lambda db: republish_calls.append(db),
    )

    fake_db = SimpleNamespace(
        connection=engine.connect,
        transaction=engine.begin,
        namespace="default",
    )

    @contextmanager
    def fake_build_services(**_kwargs):
        yield SimpleNamespace(database=fake_db)

    monkeypatch.setattr(app_module, "build_services", fake_build_services)

    fastapi_app = app_module.create_app(database=fake_db, start_coordinator=False)
    with TestClient(fastapi_app) as client:
        assert republish_calls == [fake_db]

        # Valid POST callback records interaction and redacts Authorization header.
        r1 = client.post(
            f"/internal/oob/callback/{probe['token']}/ping?x=1",
            headers={"Authorization": "Bearer super-secret-oob-token"},
            content=b"blind-rce-proof",
        )
        assert r1.status_code == 200
        assert r1.json() == {"ok": True, "matched": True}

        # Unknown hex token returns matched=False.
        r2 = client.get("/internal/oob/callback/" + "f" * 24)
        assert r2.status_code == 200
        assert r2.json() == {"ok": True, "matched": False}

        # Non-ASCII path returns matched=False safely.
        r3 = client.get("/internal/oob/callback/非ASCII路径")
        assert r3.status_code == 200
        assert r3.json() == {"ok": True, "matched": False}

    with engine.begin() as conn:
        polled = oob_service.poll_oob_interactions(
            conn, PROJECT_A, probe_id=probe["probe_id"]
        )
    assert polled["total_callbacks"] == 1
    interaction = polled["probes"][0]["interactions"][0]
    assert "super-secret-oob-token" not in str(interaction)
    assert interaction["headers"]["authorization"] == "Bearer <redacted>"


def test_put_intercept_rule_republishes_gateway_policies(engine, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from fastapi import FastAPI

    from cyber_agent.api.dependencies import services
    from cyber_agent.api.errors import install_errors
    from cyber_agent.scenarios.investigation import policy_engine
    from cyber_agent.scenarios.investigation.assets import intercept
    from cyber_agent.scenarios.investigation.dast import routes as dast_routes

    republished = []
    monkeypatch.setattr(intercept, "upsert_rule", lambda *a, **kw: None)
    monkeypatch.setattr(
        policy_engine,
        "republish_gateway_policies",
        lambda db: republished.append(db),
    )

    api = FastAPI()
    install_errors(api)
    api.include_router(dast_routes.router)
    fake_db = SimpleNamespace(
        connection=lambda: nullcontext(None),
        transaction=lambda: nullcontext(None),
    )
    api.dependency_overrides[services] = lambda: SimpleNamespace(database=fake_db)

    client = TestClient(api)
    res = client.put(
        "/api/dast/intercept-rules",
        json={"kind": "domain_suffix", "value": "internal.corp", "action": "block"},
    )
    assert res.status_code == 200
    assert res.json()["saved"] is True
    assert republished == [fake_db]
