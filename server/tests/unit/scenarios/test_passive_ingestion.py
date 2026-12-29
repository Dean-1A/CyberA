"""Unit tests for Phase 1 P1-C1: Gateway Passive Traffic Ingestion Pipeline."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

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

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import passive_ingestion, passive_signals
from cyber_agent.scenarios.investigation.assets import coverage, intercept
from cyber_agent.scenarios.investigation.assets import scope as asset_scope
from cyber_agent.scenarios.investigation.assets.models import ParameterInput

ROOT = Path(__file__).resolve().parents[3]
PROJECT_A = "proj_" + "a" * 32


def _load_gateway_store():
    path = ROOT.parent / "deploy/images/egress-gateway/traffic_store.py"
    spec = importlib.util.spec_from_file_location("gateway_traffic_store_passive_test", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gateway_store = _load_gateway_store()


def _make_exchange(
    n: int,
    url: str,
    *,
    method: str = "GET",
    status: int = 200,
    req_body: bytes = b"",
    req_type: str = "application/json",
    resp_body: bytes = b"",
    resp_type: str = "application/json",
    extra_req_headers: list[str] | None = None,
    extra_resp_headers: list[str] | None = None,
):
    after_scheme = url.split("://", 1)[1]
    host_port = after_scheme.split("/", 1)[0]
    host = host_port.split(":", 1)[0]
    path_and_query = "/" + after_scheme.split("/", 1)[1] if "/" in after_scheme else "/"
    path = path_and_query.split("?", 1)[0]
    req_lines = [f"{method} {path_and_query} HTTP/1.1", f"Host: {host_port}"]
    if req_type:
        req_lines.append(f"Content-Type: {req_type}")
    if extra_req_headers:
        req_lines.extend(extra_req_headers)
    resp_lines = [f"HTTP/1.1 {status} OK", f"Content-Type: {resp_type}"]
    if extra_resp_headers:
        resp_lines.extend(extra_resp_headers)
    return gateway_store.Exchange(
        id=f"17000000{n:02d}-{n:08x}",
        ts=1_700_000_000 + n,
        host=host,
        method=method,
        url=url,
        path=path,
        status=status,
        req_head="\n".join(req_lines) + "\n",
        req_body=req_body,
        req_type=req_type,
        resp_head="\n".join(resp_lines) + "\n",
        resp_body=resp_body,
        resp_type=resp_type,
    )


@pytest.fixture
def db_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_dast_entries,
        t.investigation_project_scopes,
        t.investigation_intercept_rules,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_asset_relations,
        t.investigation_passive_signals,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        constraints = [
            UniqueConstraint(*[c.name for c in uc.columns], name=uc.name)
            for uc in source.constraints
            if isinstance(uc, UniqueConstraint)
        ]
        Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PROJECT_A,
                asset_realm="dast-shared",
                asset_revision=0,
                passive_traffic_rowid=0,
                capability_flags_json=None,
            )
        )
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=PROJECT_A,
                entry_url="https://app.target.test/",
                entry_host="app.target.test",
            )
        )
        asset_scope.record_declaration(
            conn, PROJECT_A, "domain_suffix", "target.test", "user"
        )
        asset_scope.record_declaration(
            conn, PROJECT_A, "exclude", "excluded.target.test", "user"
        )
    return engine


def test_parameter_input_backward_compatibility_and_extended_fields():
    legacy = ParameterInput(name="id", location="query")
    assert legacy.name == "id"
    assert legacy.location == "query"
    assert legacy.path is None
    assert legacy.param_type is None
    assert legacy.format_hint is None
    assert legacy.sample_shape is None

    extended = ParameterInput(
        name="user.profile.id",
        location="body",
        path="user.profile.id",
        param_type="integer",
        format_hint="int_id",
        sample_shape="int(digits=4)",
    )
    assert extended.path == "user.profile.id"
    assert extended.format_hint == "int_id"


def test_coverage_non_probe_sources_includes_passive_traffic(db_engine):
    assert "passive_traffic" in coverage.NON_PROBE_SOURCES
    with db_engine.begin() as conn:
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id="o_passive_1",
                project_id=PROJECT_A,
                asset_id="a_ep_1",
                run_id="system:passive_traffic",
                attempt=0,
                intent_id="passive",
                source_kind="passive_traffic",
                summary="passive observation",
                attributes_json={"source_kind": "passive_traffic"},
            )
        )
        # Even if a run_id were non-system, source_kind="passive_traffic" is excluded by NON_PROBE_SOURCES.
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id="o_passive_2",
                project_id=PROJECT_A,
                asset_id="a_ep_1",
                run_id="run_regular_1",
                attempt=1,
                intent_id="s001",
                source_kind="passive_traffic",
                summary="passive observation 2",
                attributes_json={"source_kind": "passive_traffic"},
            )
        )
        probes = conn.execute(
            select(t.investigation_asset_observations.c.id).where(
                t.investigation_asset_observations.c.project_id == PROJECT_A,
                coverage.run_probe(t.investigation_asset_observations),
            )
        ).scalars().all()
        assert probes == []


def test_nested_parameter_extraction_format_hints_and_credential_redaction():
    jwt_val = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    raw_password = "SuperSecretPassword99!"
    raw_cookie = "sessionid=SENSITIVE_COOKIE_ABC123456"
    raw_auth = "Bearer SENSITIVE_BEARER_XYZ987654"
    req_body = json.dumps(
        {
            "user": {
                "profile": {
                    "id": 4201,
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "email": "alice@target.test",
                    "avatar_url": "https://cdn.target.test/a.png",
                    "resume": "/uploads/reports/cv.pdf",
                },
                "password": raw_password,
            },
            "token_blob": jwt_val,
            "state": "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
        }
    ).encode()
    req_head = (
        "POST /api/users/42/update?redirect=https://app.target.test/home&doc=../etc/passwd HTTP/1.1\n"
        "Host: app.target.test\n"
        "Content-Type: application/json\n"
        f"Cookie: {raw_cookie}\n"
        f"Authorization: {raw_auth}\n"
        "X-API-Key: SENSITIVE_API_KEY_555\n"
        "X-Tenant-Id: 8812\n"
        "X-CyberAgent-Identity-Injected: A v1\n"
    )
    params = passive_ingestion.extract_parameters(
        "https://app.target.test/api/users/42/update?redirect=https://app.target.test/home&doc=../etc/passwd",
        "/api/users/{id}/update",
        req_head,
        req_body,
    )
    by_path = {(p["location"], p["path"]): p for p in params}

    assert by_path[("path", "id")]["format_hint"] == "int_id"
    assert by_path[("query", "redirect")]["format_hint"] == "url"
    assert by_path[("query", "doc")]["format_hint"] == "filepath"
    assert by_path[("header", "X-Tenant-Id")]["format_hint"] == "int_id"
    assert by_path[("body", "user.profile.id")]["format_hint"] == "int_id"
    assert by_path[("body", "user.profile.id")]["param_type"] == "integer"
    assert by_path[("body", "user.profile.uuid")]["format_hint"] == "uuid"
    assert by_path[("body", "user.profile.email")]["format_hint"] == "email"
    assert by_path[("body", "user.profile.avatar_url")]["format_hint"] == "url"
    assert by_path[("body", "user.profile.resume")]["format_hint"] == "filepath"
    assert by_path[("body", "token_blob")]["format_hint"] == "jwt"
    assert by_path[("body", "state")]["format_hint"] == "serialized"
    assert by_path[("body", "user.password")]["sample_shape"] == "<redacted>"

    # Auth / cookie / identity headers must NEVER be extracted as parameters
    header_names = {p["path"].lower() for p in params if p["location"] == "header"}
    assert "cookie" not in header_names
    assert "authorization" not in header_names
    assert "x-api-key" not in header_names
    assert "x-cyberagent-identity-injected" not in header_names

    # ZERO raw credentials/tokens/emails/passwords anywhere in extracted parameters!
    dumped = json.dumps(params)
    for secret in (
        jwt_val,
        raw_password,
        raw_cookie,
        "SENSITIVE_COOKIE_ABC123456",
        raw_auth,
        "SENSITIVE_BEARER_XYZ987654",
        "SENSITIVE_API_KEY_555",
        "alice@target.test",
    ):
        assert secret not in dumped


def test_incremental_ingestion_multi_identity_matrix_and_overview(db_engine, tmp_path):
    writer = gateway_store.TrafficStore(tmp_path)
    # Batch 1: anon (401) + Account A (200) on /api/orders/{id}, plus out-of-scope & excluded hosts
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                1,
                "https://app.target.test/api/orders/101?expand=items",
                status=401,
                resp_body=b'{"error":"unauthorized"}',
                extra_resp_headers=["Server: nginx/1.24.0"],
            ),
            _make_exchange(
                2,
                "https://app.target.test/api/orders/101?expand=items",
                status=200,
                extra_req_headers=["X-CyberAgent-Identity-Injected: A v1"],
                resp_body=b'{"id":101,"owner":"alice","total":99,"items":[{"sku":"X1"}]}',
            ),
            _make_exchange(
                3,
                "https://thirdparty.cdn.example/analytics.js",
                status=200,
                resp_body=b'const aws = "AKIAIOSFODNN7EXAMPLE";',
                resp_type="application/javascript",
            ),
            _make_exchange(
                4,
                "https://excluded.target.test/admin",
                status=200,
                resp_body=b'{"secret":"nope"}',
            ),
        ],
    )

    with db_engine.begin() as conn:
        # Add an intercept block rule for blocked.target.test
        intercept.upsert_rule(conn, "domain_suffix", "blocked.target.test", "block")
        res1 = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path, max_batch=200
        )
        assert res1["enabled"] is True
        assert res1["shadow"] is False
        assert res1["ingested"] == 2
        assert res1["endpoints_upserted"] == 1
        assert res1["dropped_out_of_scope"] == 2
        assert res1["last_rowid"] == 4
        assert res1["signals_recorded"] >= 1  # Server: nginx/1.24.0

        # Out-of-scope / excluded traffic must NOT create assets or signals!
        asset_labels = set(conn.scalars(select(t.investigation_assets.c.label)).all())
        assert "GET https://app.target.test/api/orders/{id}" in asset_labels
        assert not any("thirdparty.cdn.example" in lbl for lbl in asset_labels)
        assert not any("excluded.target.test" in lbl for lbl in asset_labels)
        sigs = passive_signals.list_signals(conn, PROJECT_A)
        assert not any(s["signal_kind"] == "hardcoded_secret" for s in sigs)

        # Re-running with no new traffic is a clean no-op
        res_noop = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path, max_batch=200
        )
        assert res_noop["ingested"] == 0
        assert res_noop["last_rowid"] == 4

    # Batch 2: Account A on another order ID (same JSON schema, different values & length),
    # Account B getting 403 different JSON schema, plus intercept-blocked host
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                5,
                "https://app.target.test/api/orders/202?expand=items",
                status=200,
                extra_req_headers=["X-CyberAgent-Identity-Injected: A v2"],
                resp_body=b'{"id":202,"owner":"alice_longer_name","total":1500,"items":[{"sku":"Y999"}]}',
            ),
            _make_exchange(
                6,
                "https://app.target.test/api/orders/101?expand=items",
                status=403,
                extra_req_headers=["X-CyberAgent-Identity-Injected: B v1"],
                resp_body=b'{"error":"forbidden","code":"ERR_OWNER"}',
            ),
            _make_exchange(
                7,
                "https://blocked.target.test/internal",
                status=200,
                resp_body=b'{"ok":true}',
            ),
        ],
    )
    writer.close()

    with db_engine.begin() as conn:
        res2 = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path, max_batch=200
        )
        assert res2["ingested"] == 2
        assert res2["dropped_out_of_scope"] == 1
        assert res2["dropped_blocked"] == 1
        assert res2["last_rowid"] == 7

        # Verify blocked host was rejected
        labels = set(conn.scalars(select(t.investigation_assets.c.label)).all())
        assert not any("blocked.target.test" in lbl for lbl in labels)

        # Verify passive_overview aggregates anon, A, B across incremental batches
        overview = passive_ingestion.passive_overview(conn, PROJECT_A, limit=25)
        assert overview["last_rowid"] == 7
        assert overview["endpoint_count"] == 1
        assert overview["multi_identity_diff_count"] == 1
        ep = overview["endpoints"][0]
        assert ep["label"] == "GET https://app.target.test/api/orders/{id}"
        assert ep["role"] == "passive"
        assert ep["has_identity_diff"] is True
        assert "status_diff" in ep["diff_reasons"]
        assert "schema_diff" in ep["diff_reasons"]

        matrix = ep["identity_matrix"]
        assert set(matrix.keys()) == {"anon", "A", "B"}
        assert matrix["anon"]["statuses"] == [401]
        assert matrix["A"]["statuses"] == [200]
        assert matrix["B"]["statuses"] == [403]
        # Two A responses with same schema but different values -> single identical key-tree hash,
        # and min_len < max_len!
        assert len(matrix["A"]["json_key_tree_hashes"]) == 1
        assert len(matrix["A"]["json_key_tree_hash"]) == 64
        assert matrix["A"]["min_len"] < matrix["A"]["max_len"]
        assert matrix["A"]["sample_count"] == 2
        # A's schema hash differs from B's error schema hash and anon's error schema hash
        assert matrix["A"]["json_key_tree_hash"] != matrix["B"]["json_key_tree_hash"]
        assert matrix["anon"]["json_key_tree_hash"] != matrix["B"]["json_key_tree_hash"]


def test_shadow_mode_does_not_mutate_db_or_watermark(db_engine, tmp_path):
    writer = gateway_store.TrafficStore(tmp_path)
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                1,
                "https://app.target.test/api/profile",
                status=200,
                extra_req_headers=["X-CyberAgent-Identity-Injected: A v1"],
                extra_resp_headers=["Server: Werkzeug/3.0.1"],
                resp_body=b'{"user":"alice"}',
            )
        ],
    )
    writer.close()

    with db_engine.begin() as conn:
        result = passive_ingestion.ingest_project_traffic(
            conn,
            PROJECT_A,
            traffic_root=tmp_path,
            flags={"passive_ingestion": True, "passive_ingestion_shadow": True, "passive_signals": True},
        )
        assert result["shadow"] is True
        assert result["ingested"] == 1
        assert result["endpoints_seen"] == 1
        assert result["endpoints_upserted"] == 0
        assert result["signals_detected"] >= 1
        assert result["signals_recorded"] == 0
        assert result["last_rowid"] == 0
        assert result["would_advance_to_rowid"] == 1

        # Zero DB mutations!
        assert conn.scalars(select(t.investigation_assets.c.id)).all() == []
        assert conn.scalars(select(t.investigation_asset_observations.c.id)).all() == []
        assert conn.scalars(select(t.investigation_passive_signals.c.id)).all() == []
        rowid = conn.execute(
            select(t.investigation_projects.c.passive_traffic_rowid).where(
                t.investigation_projects.c.project_id == PROJECT_A
            )
        ).scalar_one()
        assert rowid == 0


def test_feature_flag_disable_rollback(db_engine, tmp_path):
    writer = gateway_store.TrafficStore(tmp_path)
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                1,
                "https://app.target.test/api/health",
                status=200,
                extra_resp_headers=["Server: Apache/2.4.57"],
                resp_body=b'{"ok":true}',
            )
        ],
    )
    writer.close()

    with db_engine.begin() as conn:
        # 1. Disabling passive_ingestion returns immediately without touching DB or watermark
        disabled = passive_ingestion.ingest_project_traffic(
            conn,
            PROJECT_A,
            traffic_root=tmp_path,
            flags={"passive_ingestion": False, "passive_signals": True},
        )
        assert disabled["enabled"] is False
        assert disabled["ingested"] == 0
        assert disabled["last_rowid"] == 0
        assert conn.scalars(select(t.investigation_assets.c.id)).all() == []

        # 2. Enabling passive_ingestion while disabling passive_signals ingests endpoint only
        no_sigs = passive_ingestion.ingest_project_traffic(
            conn,
            PROJECT_A,
            traffic_root=tmp_path,
            flags={"passive_ingestion": True, "passive_signals": False},
        )
        assert no_sigs["enabled"] is True
        assert no_sigs["ingested"] == 1
        assert no_sigs["endpoints_upserted"] == 1
        assert no_sigs["signals_recorded"] == 0
        assert passive_signals.list_signals(conn, PROJECT_A) == []


def test_existing_asset_role_is_preserved_not_downgraded_to_passive(db_engine, tmp_path):
    writer = gateway_store.TrafficStore(tmp_path)
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                1,
                "https://app.target.test/api/items",
                status=200,
                resp_body=b'{"items":[]}',
            )
        ],
    )
    writer.close()

    # Pre-seed the exact endpoint with role="observed"
    from cyber_agent.scenarios.investigation.assets import identity as asset_identity
    from cyber_agent.scenarios.investigation.assets import service as asset_service
    from cyber_agent.scenarios.investigation.assets.models import ObservationInput

    topo = asset_identity.normalize(
        ObservationInput(
            client_ref="ep",
            kind="endpoint",
            target="https://app.target.test/api/items",
            method="GET",
            summary="active probe",
        )
    )
    with db_engine.begin() as conn:
        ep_ident = topo.identities[topo.target_index]
        ep_id = asset_service.identity_id(conn, "dast-shared", ep_ident)
        conn.execute(
            insert(t.investigation_project_assets).values(
                project_id=PROJECT_A,
                asset_id=ep_id,
                role="observed",
                scope_status="in_scope",
            )
        )

        res = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path
        )
        assert res["endpoints_upserted"] == 1
        role = conn.execute(
            select(t.investigation_project_assets.c.role).where(
                t.investigation_project_assets.c.project_id == PROJECT_A,
                t.investigation_project_assets.c.asset_id == ep_id,
            )
        ).scalar_one()
        assert role == "observed"


def test_form_multipart_and_max_batch_pagination(db_engine, tmp_path):
    writer = gateway_store.TrafficStore(tmp_path)
    multipart_body = (
        b"------WebKitFormBoundary\r\n"
        b'Content-Disposition: form-data; name="avatar"; filename="shell.png"\r\n'
        b"Content-Type: image/png\r\n\r\n"
        b"fakecontent\r\n"
        b"------WebKitFormBoundary\r\n"
        b'Content-Disposition: form-data; name="bio"\r\n\r\n'
        b"hello world\r\n"
        b"------WebKitFormBoundary--\r\n"
    )
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                1,
                "https://app.target.test/login",
                method="POST",
                status=302,
                req_type="application/x-www-form-urlencoded",
                req_body=b"email=bob%40target.test&password=RawFormPassword123&next=https%3A%2F%2Fapp.target.test%2Fdash",
                resp_type="text/html",
                resp_body=b"Redirecting",
            ),
            _make_exchange(
                2,
                "https://app.target.test/upload",
                method="POST",
                status=201,
                req_type="multipart/form-data; boundary=----WebKitFormBoundary",
                req_body=multipart_body,
                resp_type="application/json",
                resp_body=b'{"uploaded":true}',
            ),
            _make_exchange(
                3,
                "https://app.target.test/api/avatar/download",
                method="GET",
                status=200,
                resp_type="image/png",
                resp_body=b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
            ),
        ],
    )
    writer.close()

    with db_engine.begin() as conn:
        # Page through with max_batch=2, then remaining 1
        r1 = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path, max_batch=2
        )
        assert r1["ingested"] == 2
        assert r1["last_rowid"] == 2

        r2 = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path, max_batch=2
        )
        assert r2["ingested"] == 1
        assert r2["last_rowid"] == 3

        overview = passive_ingestion.passive_overview(conn, PROJECT_A, limit=10)
        assert overview["endpoint_count"] == 3
        by_label = {ep["label"]: ep for ep in overview["endpoints"]}

        login_params = {(p["location"], p["path"]): p for p in by_label["POST https://app.target.test/login"]["parameters"]}
        assert login_params[("body", "email")]["format_hint"] == "email"
        assert login_params[("body", "next")]["format_hint"] == "url"
        assert login_params[("body", "password")]["sample_shape"] == "<redacted>"
        assert "RawFormPassword123" not in json.dumps(overview)

        upload_params = {(p["location"], p["path"]): p for p in by_label["POST https://app.target.test/upload"]["parameters"]}
        assert upload_params[("body", "avatar")]["format_hint"] == "filepath"
        assert upload_params[("body", "avatar")]["param_type"] == "file"

        # Binary response has json_key_tree_hash = None
        avatar_matrix = by_label["GET https://app.target.test/api/avatar/download"]["identity_matrix"]
        assert avatar_matrix["anon"]["json_key_tree_hash"] is None


def test_missing_traffic_store_returns_gracefully(db_engine, tmp_path):
    with db_engine.begin() as conn:
        res = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path
        )
        assert res["enabled"] is True
        assert res["ingested"] == 0
        assert res["skipped_static_assets"] == 0
        assert res["last_rowid"] == 0
        assert res["reason"] == "no_traffic_store"


def test_static_asset_noise_skipped_and_cursor_advances(db_engine, tmp_path):
    writer = gateway_store.TrafficStore(tmp_path)
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                1,
                "https://app.target.test/static/logo.png",
                resp_type="image/png",
                resp_body=b"\x89PNG\r\n\x1a\n",
            ),
            _make_exchange(
                2,
                "https://app.target.test/static/site.css",
                resp_type="text/css",
                resp_body=b"body { color: #000; }",
            ),
            _make_exchange(
                3,
                "https://app.target.test/fonts/inter.woff2",
                resp_type="font/woff2",
                resp_body=b"wOF2",
            ),
            _make_exchange(
                4,
                "https://app.target.test/static/app.js.map",
                resp_type="application/json",
                resp_body=b'{"version":3,"sources":[]}',
            ),
            _make_exchange(
                5,
                "https://app.target.test/docs/brochure.pdf",
                resp_type="application/pdf",
                resp_body=b"%PDF-1.7",
            ),
            _make_exchange(
                6,
                "https://app.target.test/api/v1/profile",
                resp_type="application/json",
                resp_body=b'{"id":1}',
            ),
        ],
    )
    writer.close()

    with db_engine.begin() as conn:
        res = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, traffic_root=tmp_path
        )
        assert res["ingested"] == 1
        assert res["endpoints_upserted"] == 1
        assert res["skipped_static_assets"] == 5
        assert res["last_rowid"] == 6

        labels = set(conn.scalars(select(t.investigation_assets.c.label)).all())
        assert "GET https://app.target.test/api/v1/profile" in labels
        for noise in ("logo.png", "site.css", "inter.woff2", "app.js.map", "brochure.pdf"):
            assert not any(noise in lbl for lbl in labels)

        # Cursor advanced past all skipped static assets
        rowid = conn.execute(
            select(t.investigation_projects.c.passive_traffic_rowid).where(
                t.investigation_projects.c.project_id == PROJECT_A
            )
        ).scalar_one()
        assert rowid == 6


def test_two_phase_read_pending_traffic_and_string_capability_flags(db_engine, tmp_path):
    writer = gateway_store.TrafficStore(tmp_path)
    writer.write(
        PROJECT_A,
        [
            _make_exchange(
                1,
                "https://app.target.test/api/v1/orders/42",
                resp_body=b'{"order_id":42}',
            ),
            _make_exchange(
                2,
                "https://app.target.test/favicon.ico",
                resp_type="image/x-icon",
                resp_body=b"\x00\x00\x01\x00",
            ),
        ],
    )
    writer.close()

    # Phase 1: read SQLite + blobs outside any DB transaction
    preloaded = passive_ingestion.read_pending_traffic(
        PROJECT_A, last_rowid=0, traffic_root=tmp_path, max_batch=50
    )
    assert len(preloaded) == 2

    # Remove traffic store to prove Phase 2 never touches SQLite or filesystem
    (tmp_path / PROJECT_A / "index.sqlite").unlink()

    with db_engine.begin() as conn:
        # Also verify capability_flags_json returned as raw JSON string works safely
        conn.execute(
            t.investigation_projects.update()
            .where(t.investigation_projects.c.project_id == PROJECT_A)
            .values(
                capability_flags_json=json.dumps(
                    {"passive_ingestion": True, "passive_signals": False}
                )
            )
        )
        res = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, preloaded_rows=preloaded
        )
        assert res["enabled"] is True
        assert res["ingested"] == 1
        assert res["endpoints_upserted"] == 1
        assert res["skipped_static_assets"] == 1
        assert res["last_rowid"] == 2

        # Re-passing stale preloaded rows is a clean no-op because cursor advanced
        res2 = passive_ingestion.ingest_project_traffic(
            conn, PROJECT_A, preloaded_rows=preloaded
        )
        assert res2["ingested"] == 0
        assert res2["last_rowid"] == 2

