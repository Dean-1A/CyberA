"""Unit tests for read-only CLI Server routes (/traffic, /traffic/{id}, /telemetry)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, insert
from sqlalchemy.exc import OperationalError

from cyber_agent.api.dependencies import services
from cyber_agent.api.errors import install_errors
from cyber_agent.api.history import READ_VIEWS, HistoryMiddleware
from cyber_agent.api.routes import cli_ops
from cyber_agent.core.projects.models import ProjectNotFound


def _create_traffic_store(root: Path, project_id: str) -> Path:
    pdir = root / project_id
    pdir.mkdir(parents=True, exist_ok=True)
    db_path = pdir / "index.sqlite"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE exchanges (
          id TEXT PRIMARY KEY,
          ts INTEGER,
          host TEXT,
          method TEXT,
          url_template TEXT,
          url TEXT,
          status INTEGER,
          content_type TEXT,
          req_len INTEGER,
          resp_len INTEGER
        );
        CREATE TABLE exchange_bodies (
          id TEXT PRIMARY KEY,
          req_head TEXT NOT NULL DEFAULT '',
          req_body BLOB,
          req_blob TEXT,
          resp_head TEXT NOT NULL DEFAULT '',
          resp_body BLOB,
          resp_blob TEXT,
          req_state TEXT,
          resp_state TEXT
        );
        """
    )
    rows = [
        (
            "100-aaaaaaaa",
            1700000100,
            "app.example.test",
            "GET",
            "https://app.example.test/api/users/{id}",
            "https://app.example.test/api/users/42"
            "?token=tok123&api_key=k1&apikey=k2&access_token=at3"
            "&secret=sec4&password=pw5&sig=s6&signature=s7&page=2",
            200,
            "application/json",
            0,
            19,
            "GET /api/users/42?token=tok123&api_key=k1&secret=sec4&page=2 HTTP/1.1\r\n"
            "Host: app.example.test\r\n"
            "Authorization: Bearer super-secret-jwt\r\n"
            "Cookie: session=secret-cookie-val; theme=dark\r\n"
            "X-Api-Key: secret-api-key\r\n"
            "X-Session-Token: sess-tok-secret\r\n"
            "X-Csrf-Token: csrf-secret\r\n"
            "X-Xsrf-Token: xsrf-secret\r\n"
            "X-Secret: top-x-secret\r\n"
            "X-Secret-Key: top-x-secret-key\r\n"
            "X-CyberAgent-Identity-Injected: A 1\r\n\r\n",
            b"",
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Set-Cookie: sid=top-secret; HttpOnly; Secure\r\n"
            "X-Csrf-Token: resp-csrf-secret\r\n\r\n",
            b'{"id":42,"ok":true}',
        ),
        (
            "150-a2a2a2a2",
            1700000150,
            "app.example.test",
            "GET",
            "https://app.example.test/api/admin",
            "https://app.example.test/api/admin",
            200,
            "application/json",
            0,
            11,
            "GET /api/admin HTTP/1.1\r\n"
            "Host: app.example.test\r\n"
            "X-CyberAgent-Identity-Injected: Admin 2\r\n\r\n",
            b"",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
            b'{"ok":true}',
        ),
        (
            "200-bbbbbbbb",
            1700000200,
            "app.example.test",
            "POST",
            "https://app.example.test/api/admin/export",
            "https://app.example.test/api/admin/export",
            403,
            "application/json",
            14,
            22,
            "POST /api/admin/export HTTP/1.1\r\n"
            "Host: app.example.test\r\n"
            "X-CyberAgent-Identity-Injected: B 3\r\n\r\n",
            b'{"scope":"all"}',
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n",
            b'{"error":"forbidden"}',
        ),
        (
            "250-dddddddd",
            1700000250,
            "app.example.test",
            "GET",
            "https://app.example.test/api/legacy",
            "https://app.example.test/api/legacy",
            200,
            "application/json",
            0,
            11,
            "GET /api/legacy HTTP/1.1\r\n"
            "Host: app.example.test\r\n"
            "X-Cyber-Identity: legacy_u\r\n\r\n",
            b"",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
            b'{"ok":true}',
        ),
        (
            "260-eeeeeeee",
            1700000260,
            "app.example.test",
            "GET",
            "https://app.example.test/api/legacy-other",
            "https://app.example.test/api/legacy-other",
            200,
            "application/json",
            0,
            11,
            "GET /api/legacy-other HTTP/1.1\r\n"
            "Host: app.example.test\r\n"
            "X-Cyber-Identity: legacy_user\r\n\r\n",
            b"",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
            b'{"ok":true}',
        ),
        (
            "300-cccccccc",
            1700000300,
            "static.example.test",
            "GET",
            "https://static.example.test/app.js",
            "https://static.example.test/app.js",
            200,
            "application/javascript",
            0,
            15,
            "GET /app.js HTTP/1.1\r\nHost: static.example.test\r\n\r\n",
            b"",
            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n",
            b"console.log(1);",
        ),
    ]
    for r in rows:
        conn.execute(
            "INSERT INTO exchanges VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            r[:10],
        )
        conn.execute(
            "INSERT INTO exchange_bodies VALUES (?, ?, ?, NULL, ?, ?, NULL, 'complete', 'complete')",
            (r[0], r[10], r[11], r[12], r[13]),
        )
    conn.commit()
    conn.close()
    return db_path


class _FakeConn:
    def __init__(self, *, missing_table: bool = False):
        self.missing_table = missing_table

    def execute(self, stmt):
        if self.missing_table:
            raise OperationalError(
                "SELECT 1", {}, Exception("1146, \"Table 'x' doesn't exist\"")
            )

        class _Result:
            def scalar_one_or_none(self):
                return None

            def fetchone(self):
                return None

            def fetchall(self):
                return []

            def all(self):
                return []

        return _Result()


def _make_app(known_projects: dict[str, Any], *, missing_table: bool = False, conn_factory=None):
    app = FastAPI()
    install_errors(app)
    app.include_router(cli_ops.router)

    @contextmanager
    def _connection():
        if conn_factory is not None:
            with conn_factory() as real_conn:
                yield real_conn
        else:
            yield _FakeConn(missing_table=missing_table)

    container = SimpleNamespace(database=SimpleNamespace(connection=_connection))
    app.dependency_overrides[services] = lambda: container
    return app


def test_traffic_search_unavailable_when_env_unset(monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_TRAFFIC_DIR", raising=False)
    project = SimpleNamespace(id="p1")
    monkeypatch.setattr(
        cli_ops,
        "get_project",
        lambda conn, pid: project if pid == "p1" else (_ for _ in ()).throw(ProjectNotFound(pid)),
    )
    client = TestClient(_make_app({"p1": project}))
    resp = client.get("/api/projects/p1/traffic")
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"
    assert resp.json() == {
        "available": False,
        "items": [],
        "total": 0,
        "limit": 50,
        "offset": 0,
    }


def test_traffic_search_unavailable_when_db_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    project = SimpleNamespace(id="p_empty")
    monkeypatch.setattr(cli_ops, "get_project", lambda conn, pid: project)
    client = TestClient(_make_app({"p_empty": project}))
    resp = client.get("/api/projects/p_empty/traffic")
    assert resp.status_code == 200
    assert resp.json()["available"] is False
    assert resp.json()["items"] == []


def test_traffic_search_filters_real_injected_identity_without_substring_collision(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    _create_traffic_store(tmp_path, "p1")
    project = SimpleNamespace(id="p1")
    monkeypatch.setattr(cli_ops, "get_project", lambda conn, pid: project)
    client = TestClient(_make_app({"p1": project}))

    # All items newest first, and sensitive query params in URLs are redacted in search output
    all_resp = client.get("/api/projects/p1/traffic")
    assert all_resp.status_code == 200
    body = all_resp.json()
    assert body["available"] is True
    assert body["total"] == 6
    item_100 = next(i for i in body["items"] if i["id"] == "100-aaaaaaaa")
    for secret in ("tok123", "k1", "k2", "at3", "sec4", "pw5", "s6", "s7"):
        assert secret not in item_100["url"]
    assert "token=<redacted>" in item_100["url"]
    assert "api_key=<redacted>" in item_100["url"]
    assert "page=2" in item_100["url"]

    # Identity "A" matches X-CyberAgent-Identity-Injected: A 1, NOT Admin 2
    id_a = client.get("/api/projects/p1/traffic", params={"identity": "A"})
    assert id_a.status_code == 200
    assert [i["id"] for i in id_a.json()["items"]] == ["100-aaaaaaaa"]

    # Identity "Admin" matches Admin 2 only
    id_admin = client.get("/api/projects/p1/traffic", params={"identity": "Admin"})
    assert id_admin.status_code == 200
    assert [i["id"] for i in id_admin.json()["items"]] == ["150-a2a2a2a2"]

    # Combined filters with real injected identity B 3
    filtered = client.get(
        "/api/projects/p1/traffic",
        params={
            "host": "app.example.test",
            "method": "post",
            "path_contains": "/api/admin",
            "status_min": 400,
            "status_max": 499,
            "identity": "B",
        },
    )
    assert filtered.status_code == 200
    fbody = filtered.json()
    assert fbody["total"] == 1
    assert fbody["items"][0]["id"] == "200-bbbbbbbb"
    assert fbody["items"][0]["status"] == 403

    # Legacy X-Cyber-Identity exact match without substring collision (legacy_u != legacy_user)
    id_leg = client.get("/api/projects/p1/traffic", params={"identity": "legacy_u"})
    assert id_leg.status_code == 200
    assert [i["id"] for i in id_leg.json()["items"]] == ["250-dddddddd"]

    # Pagination
    page = client.get("/api/projects/p1/traffic", params={"limit": 1, "offset": 1})
    assert page.status_code == 200
    assert page.json()["total"] == 6
    assert [i["id"] for i in page.json()["items"]] == ["260-eeeeeeee"]

    # Bad host port -> 422
    bad = client.get("/api/projects/p1/traffic", params={"host": "app.example.test:notaport"})
    assert bad.status_code == 422


def test_traffic_get_redacts_all_secrets_and_opens_sqlite_once(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    _create_traffic_store(tmp_path, "p1")
    project = SimpleNamespace(id="p1")
    monkeypatch.setattr(cli_ops, "get_project", lambda conn, pid: project)

    # Verify single SQLite open (traffic.exchange called once per request)
    orig_exchange = cli_ops.traffic.exchange
    calls = {"n": 0}

    def _spy_exchange(*args, **kwargs):
        calls["n"] += 1
        return orig_exchange(*args, **kwargs)

    monkeypatch.setattr(cli_ops.traffic, "exchange", _spy_exchange)

    client = TestClient(_make_app({"p1": project}))
    resp = client.get("/api/projects/p1/traffic/100-aaaaaaaa")
    assert resp.status_code == 200
    assert calls["n"] == 1
    assert resp.headers["cache-control"] == "no-store"
    data = resp.json()
    assert data["id"] == "100-aaaaaaaa"
    assert data["host"] == "app.example.test"
    assert data["status"] == 200

    # Verify sensitive header values (standard + extra) and query params are redacted
    for leaked in (
        "super-secret-jwt",
        "secret-cookie-val",
        "secret-api-key",
        "sess-tok-secret",
        "csrf-secret",
        "xsrf-secret",
        "top-x-secret",
        "top-x-secret-key",
        "tok123",
        "sec4",
    ):
        assert leaked not in data["request"]
        assert leaked not in data["url"]
    assert "top-secret" not in data["response"]
    assert "resp-csrf-secret" not in data["response"]
    assert "Bearer <redacted>" in data["request"]
    assert "session=<redacted>" in data["request"]
    assert "X-Session-Token: <redacted>" in data["request"]
    assert "X-Csrf-Token: <redacted>" in data["request"]
    assert "X-Xsrf-Token: <redacted>" in data["request"]
    assert "X-Secret: <redacted>" in data["request"]
    assert "X-Secret-Key: <redacted>" in data["request"]
    assert "token=<redacted>" in data["request"]
    assert "page=2" in data["request"]
    assert "sid=<redacted>" in data["response"]
    assert "X-Csrf-Token: <redacted>" in data["response"]

    # Missing & invalid ids -> 404
    assert client.get("/api/projects/p1/traffic/999-deadbeef").status_code == 404
    assert client.get("/api/projects/p1/traffic/not-a-valid-id").status_code == 404


def test_traffic_corrupt_sqlite_returns_503_and_same_origin_blocks_cross_site(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    pdir = tmp_path / "p_bad"
    pdir.mkdir(parents=True)
    (pdir / "index.sqlite").write_bytes(b"not a valid sqlite database!!!")
    project = SimpleNamespace(id="p_bad")
    monkeypatch.setattr(cli_ops, "get_project", lambda conn, pid: project)

    client = TestClient(_make_app({"p_bad": project}))
    assert client.get("/api/projects/p_bad/traffic").status_code == 503
    assert client.get("/api/projects/p_bad/traffic/100-aaaaaaaa").status_code == 503

    # Cross-site browser requests are blocked with 403 while CLI (no Origin) passes
    assert (
        client.get(
            "/api/projects/p_bad/traffic",
            headers={"Origin": "https://evil.example.test"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/projects/p_bad/traffic",
            headers={"Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )


def test_traffic_returns_404_for_unknown_project(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))

    def _missing(conn, pid):
        raise ProjectNotFound(f"Project {pid} not found")

    monkeypatch.setattr(cli_ops, "get_project", _missing)
    client = TestClient(_make_app({}))
    assert client.get("/api/projects/unknown/traffic").status_code == 404
    assert client.get("/api/projects/unknown/traffic/100-aaaaaaaa").status_code == 404


def test_telemetry_uses_real_load_run_output_counts_and_deadline_fallback(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    (tmp_path / "_noise_telemetry.json").write_text(
        json.dumps(
            {
                "p1": {
                    "updated_at": 1700000500.0,
                    "prefixes": {
                        "app.example.test/api/login": {
                            "host": "app.example.test",
                            "path_prefix": "/api/login",
                            "requests": 20,
                            "status_429": 12,
                            "status_503": 0,
                            "waf_blocks": 2,
                            "backoff_count": 12,
                            "avg_latency_ms": 120.5,
                            "block_rate": 0.6,
                        }
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    # Real SQLite DB with investigation tables so runtime_telemetry.load_run_output_counts runs for real
    engine = create_engine(f"sqlite:///{tmp_path / 'inv.sqlite'}")
    md = MetaData()
    tbl_proj = Table(
        "investigation_projects",
        md,
        Column("project_id", String(64), primary_key=True),
        Column("token_budget_limit", Integer, nullable=True),
        Column("deadline_budget_seconds", Integer, nullable=True),
    )
    Table(
        "investigation_asset_observations",
        md,
        Column("project_id", String(64)),
        Column("run_id", String(128)),
    )
    Table(
        "investigation_finding_occurrences",
        md,
        Column("project_id", String(64)),
        Column("run_id", String(128)),
    )
    tbl_receipts = Table(
        "investigation_tool_receipts",
        md,
        Column("project_id", String(64)),
        Column("run_id", String(128)),
        Column("tool_name", String(128)),
    )
    tbl_prims = Table(
        "investigation_primitives",
        md,
        Column("id", String(64), primary_key=True),
        Column("project_id", String(64)),
        Column("source_fact_id", String(64)),
    )
    tbl_edges = Table(
        "investigation_intent_edges",
        md,
        Column("project_id", String(64)),
        Column("intent_id", String(64)),
        Column("fact_id", String(64)),
        Column("edge_role", String(32)),
    )
    tbl_facts = Table(
        "investigation_facts",
        md,
        Column("id", String(64), primary_key=True),
        Column("project_id", String(64)),
        Column("withdrawn_at", String(64), nullable=True),
    )
    md.create_all(engine)

    with engine.begin() as seed:
        seed.execute(
            insert(tbl_proj).values(
                project_id="p1",
                token_budget_limit=200_000,
                deadline_budget_seconds=1800,
            )
        )
        # Productive run r2 produced a primitive via tool receipt and product edge
        seed.execute(
            insert(tbl_receipts).values(
                project_id="p1", run_id="p1/exec/2", tool_name="record_primitive"
            )
        )
        seed.execute(
            insert(tbl_prims).values(
                id="prim1", project_id="p1", source_fact_id="f001"
            )
        )
        seed.execute(
            insert(tbl_edges).values(
                project_id="p1",
                intent_id="i002",
                fact_id="f001",
                edge_role="product",
            )
        )
        seed.execute(
            insert(tbl_facts).values(
                id="f001", project_id="p1", withdrawn_at=None
            )
        )

    project = SimpleNamespace(
        id="p1",
        status="active",
        execution_seconds=120.0,
        started_at=datetime.now(UTC) - timedelta(seconds=30),
    )
    runs = [
        SimpleNamespace(
            run_id="p1/exec/1",
            work_ref="i001",
            status="succeeded",
            context={
                "sub_goal_id": "sg_low",
                "usage": {"input_tokens": 110_000, "output_tokens": 20_000},
                "budget": {"turns_completed": 8},
            },
            finished_at=datetime.now(UTC),
        ),
        SimpleNamespace(
            run_id="p1/exec/2",
            work_ref="i002",
            status="succeeded",
            context={
                "sub_goal_id": "sg_good",
                "usage": {"input_tokens": 35_000, "output_tokens": 10_000},
                "budget": {"turns_completed": 7},
            },
            finished_at=datetime.now(UTC),
        ),
    ]

    monkeypatch.setattr(cli_ops, "get_project", lambda conn, pid: project)
    monkeypatch.setattr(cli_ops, "list_runs", lambda conn, pid: runs)
    # No investigation_project_policies row -> exercises fallback to investigation_projects
    monkeypatch.setattr(cli_ops.policy_engine, "current_policy", lambda conn, pid: None)

    client = TestClient(_make_app({"p1": project}, conn_factory=engine.connect))
    resp = client.get("/api/projects/p1/telemetry")
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"
    data = resp.json()
    assert data["project_id"] == "p1"
    assert data["run_count"] == 2
    assert data["budget"]["total_tokens"] == 175_000
    assert data["budget"]["token_budget_limit"] == 200_000
    assert data["budget"]["wall_clock_limit_seconds"] == 1800
    assert data["budget"]["state"] == "warning"
    assert len(data["high_block_prefixes"]) == 1
    assert data["high_block_prefixes"][0]["prefix"] == "app.example.test/api/login"
    assert "sg_low" in data["deprioritized_subgoals"]
    assert data["branch_efficiency"]["sg_low"]["low_yield"] is True
    assert data["branch_efficiency"]["sg_good"]["primitives"] == 1
    assert data["branch_efficiency"]["sg_good"]["low_yield"] is False


def test_telemetry_handles_missing_optional_tables_safely(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    project = SimpleNamespace(id="p1", status="paused", execution_seconds=10.0)
    monkeypatch.setattr(cli_ops, "get_project", lambda conn, pid: project)
    monkeypatch.setattr(cli_ops, "list_runs", lambda conn, pid: [])
    monkeypatch.setattr(
        cli_ops.policy_engine,
        "current_policy",
        lambda conn, pid: (_ for _ in ()).throw(
            OperationalError("SELECT", {}, Exception("1146, \"Table 'x' doesn't exist\""))
        ),
    )

    client = TestClient(_make_app({"p1": project}, missing_table=True))
    resp = client.get("/api/projects/p1/telemetry")
    assert resp.status_code == 200
    data = resp.json()
    assert data["project_id"] == "p1"
    assert data["budget"]["state"] == "ok"


def test_history_middleware_allows_traffic_and_telemetry_reads(monkeypatch):
    assert "traffic" in READ_VIEWS
    assert "telemetry" in READ_VIEWS

    database = SimpleNamespace(namespace="local-ns")
    monkeypatch.setattr(HistoryMiddleware, "_database", staticmethod(lambda scope: database))
    monkeypatch.setattr(
        HistoryMiddleware,
        "_project_namespace",
        staticmethod(
            lambda db, pid: {
                "id": pid,
                "namespace": "foreign-ns",
                "public_url": None,
            }
        ),
    )
    app = FastAPI()
    app.add_middleware(HistoryMiddleware)

    @app.get("/api/projects/{project_id}/traffic")
    def _traffic(project_id: str):
        return {"available": False, "items": []}

    @app.get("/api/projects/{project_id}/telemetry")
    def _telemetry(project_id: str):
        return {"project_id": project_id}

    client = TestClient(app)
    assert client.get("/api/projects/p-foreign/traffic").status_code == 200
    assert client.get("/api/projects/p-foreign/telemetry").status_code == 200
