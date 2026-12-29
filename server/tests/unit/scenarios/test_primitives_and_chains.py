"""Tests for Attack Primitive Graph, credential redaction, and Reactive Chain Matcher (P3-C1)."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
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

from cyber_agent.core.errors import InvalidInput, ResourceMissing, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import primitives as prim
from cyber_agent.scenarios.investigation.fgs.context import (
    chain_opportunities_summary,
    decide_context_extras,
    primitives_summary,
    wake_view,
)
from cyber_agent.scenarios.investigation.fgs.heat import heat_projection

PID = "proj_" + "a" * 32


@pytest.fixture
def engine(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'primitives.db'}")
    metadata = MetaData()
    source_tables = (
        t.investigation_projects,
        t.investigation_primitives,
        t.investigation_planning_events,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_fact_assets,
        t.investigation_dast_identities,
    )
    for source in source_tables:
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
                )
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PID,
                phase="solving",
                origin_description="test",
                frontier_revision=1,
                asset_revision=0,
                capability_flags_json=None,
            )
        )
    yield engine
    engine.dispose()


def _insert_asset(conn, asset_id: str, kind: str, label: str, identity: dict, *, fact_id: str | None = None):
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_assets).values(
            id=asset_id,
            namespace="default",
            realm_id="r1",
            kind=kind,
            identity_version=1,
            identity_digest=asset_id.ljust(64, "0")[:64],
            identity_json=identity,
            label=label,
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_project_assets).values(
            project_id=PID,
            asset_id=asset_id,
            role="material",
            scope_status="in_scope",
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    if fact_id is not None:
        conn.execute(
            insert(t.investigation_fact_assets).values(
                project_id=PID,
                fact_id=fact_id,
                asset_id=asset_id,
            )
        )


def test_all_four_primitive_kinds_ids_dedup_and_verified_targets(engine):
    with engine.begin() as conn:
        p1 = prim.record_primitive(
            conn,
            PID,
            kind="credential_or_secret",
            subtype="admin_jwt",
            summary="Obtained admin JWT reference from backup endpoint",
            attributes={"auth_type": "bearer", "role": "admin"},
            account_slot="a",
            asset_id="asset-auth",
            source_fact_id="f001",
            source_traffic_id="tr001",
        )
        p2 = prim.record_primitive(
            conn,
            PID,
            kind="capability_gadget",
            subtype="ssrf_sink",
            summary="Server-side fetch parameter url on /api/fetch",
            attributes={"param": "url", "endpoint": "/api/fetch"},
            asset_id="asset-fetch",
            source_fact_id="f002",
        )
        p3 = prim.record_primitive(
            conn,
            PID,
            kind="domain_object_pool",
            subtype="order_ids",
            summary="Private order IDs 9001..9005 owned by user A",
            attributes={"object_ids": ["9001", "9005"]},
            account_slot="A",
            asset_id="asset-orders",
            source_fact_id="f003",
        )
        p4 = prim.record_primitive(
            conn,
            PID,
            kind="environment_constraint",
            subtype="waf_rule",
            summary="Cloudflare blocks raw <script> tags in query parameters",
            attributes={"waf": "cloudflare", "blocked_pattern": "<script>"},
            source_fact_id="f004",
        )

        assert [p1["id"], p2["id"], p3["id"], p4["id"]] == ["p001", "p002", "p003", "p004"]
        assert p1["account_slot"] == "A"
        assert p1["deduplicated"] is False

        # Re-recording the exact same primitive deduplicates and merges verified_targets
        p1_dup = prim.record_primitive(
            conn,
            PID,
            kind="credential_or_secret",
            subtype="admin_jwt",
            summary="Obtained admin JWT reference from backup endpoint",
            attributes={"auth_type": "bearer", "role": "admin"},
            account_slot="A",
            asset_id="asset-auth",
            verified_targets=["asset-panel"],
        )
        assert p1_dup["id"] == "p001"
        assert p1_dup["deduplicated"] is True
        assert p1_dup["verified_targets"] == ["asset-panel"]

        # mark_verified_target appends idempotently
        updated = prim.mark_verified_target(conn, PID, "p001", "asset-actuator")
        assert updated["verified_targets"] == ["asset-panel", "asset-actuator"]
        updated_again = prim.mark_verified_target(conn, PID, "p001", "asset-actuator")
        assert updated_again["verified_targets"] == ["asset-panel", "asset-actuator"]

        # list_primitives returns all active primitives and supports filtering by kind
        all_active = prim.list_primitives(conn, PID)
        assert [row["id"] for row in all_active] == ["p001", "p002", "p003", "p004"]
        gadgets = prim.list_primitives(conn, PID, kind="capability_gadget")
        assert [row["id"] for row in gadgets] == ["p002"]

        with pytest.raises(InvalidInput):
            prim.record_primitive(conn, PID, kind="unknown_kind", subtype="x", summary="bad")
        with pytest.raises(ResourceMissing):
            prim.mark_verified_target(conn, PID, "p999", "asset-x")


def test_strict_credential_redaction_never_persists_plaintext_secrets(engine):
    raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    raw_cookie = "super_secret_session_cookie_998877"
    raw_password = "UltraSecretPassword!2026"
    raw_api_key = "sk-live-secretkey1234567890abcdef"
    raw_bearer = "tok_live_abcdef1234567890XYZ"

    with engine.begin() as conn:
        recorded = prim.record_primitive(
            conn,
            PID,
            kind="credential_or_secret",
            subtype="account_session",
            summary=(
                f"Captured Authorization: Bearer {raw_bearer}, "
                f"Cookie: JSESSIONID={raw_cookie}; theme=dark, "
                f"password={raw_password}, jwt={raw_jwt}, key={raw_api_key}"
            ),
            attributes={
                "cookie": f"JSESSIONID={raw_cookie}; csrftoken=csrf_raw_9999",
                "password": raw_password,
                "access_token": raw_jwt,
                "api_key": raw_api_key,
                "cookie_name": "JSESSIONID",
                "auth_type": "bearer",
                "headers": {
                    "Authorization": f"Bearer {raw_bearer}",
                    "Cookie": f"JSESSIONID={raw_cookie}",
                    "Host": "app.target.test",
                    "Content-Type": "application/json",
                },
            },
            account_slot="A",
            source_fact_id="f010",
        )

        # Read directly from raw DB row to guarantee zero raw secret persistence
        row = dict(
            conn.execute(
                select(t.investigation_primitives).where(
                    t.investigation_primitives.c.id == recorded["id"]
                )
            )
            .mappings()
            .one()
        )
        persisted_blob = json.dumps(
            {"summary": row["summary"], "attributes": row["attributes_json"]},
            ensure_ascii=False,
        )
        for secret in (raw_jwt, raw_cookie, raw_password, raw_api_key, raw_bearer, "csrf_raw_9999"):
            assert secret not in persisted_blob
        assert "<redacted:" in row["summary"]
        assert "JSESSIONID=<redacted:cookie:" in row["summary"]
        # Redaction is strictly idempotent (never double-redacts)
        assert prim.redact_text(row["summary"]) == row["summary"]
        # PEM private keys are redacted too
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----"
        redacted_pem = prim.redact_text(f"Leaked key: {pem}")
        assert "MIIEowIBAAKCAQEAsecret" not in redacted_pem
        assert "<redacted:private_key:" in redacted_pem
        # Non-secret metadata and benign headers survive intact
        assert row["attributes_json"]["cookie_name"] == "JSESSIONID"
        assert row["attributes_json"]["auth_type"] == "bearer"
        assert row["attributes_json"]["headers"]["Host"] == "app.target.test"
        assert row["attributes_json"]["headers"]["Content-Type"] == "application/json"


def test_chain_rule_ssrf_to_internal_service_and_planning_event(engine):
    with engine.begin() as conn:
        # Stage 1: SSRF sink discovered in an early step (f010)
        ssrf = prim.record_primitive(
            conn,
            PID,
            kind="capability_gadget",
            subtype="ssrf_sink",
            summary="Unrestricted HTTP fetch via /api/preview?url=",
            attributes={"endpoint": "/api/preview", "param": "url"},
            asset_id="asset-preview",
            source_fact_id="f010",
        )
        assert ssrf["chain_opportunities"] == []

        # Public domain should NOT trigger SSRF -> internal service
        pub = prim.record_primitive(
            conn,
            PID,
            kind="domain_object_pool",
            subtype="external_host",
            summary="Public CDN host cdn.example.com:443",
            attributes={"host": "cdn.example.com", "port": 443},
            source_fact_id="f011",
        )
        assert pub["chain_opportunities"] == []

        # Stage 2: Internal service discovered later (f025)
        internal = prim.record_primitive(
            conn,
            PID,
            kind="domain_object_pool",
            subtype="internal_service",
            summary="Error trace leaked internal service 10.0.4.12:8080",
            attributes={"host": "10.0.4.12", "port": 8080},
            source_fact_id="f025",
        )
        opps = internal["chain_opportunities"]
        assert len(opps) == 1
        opp = opps[0]
        assert opp["rule"] == "ssrf_to_internal_service"
        assert opp["emitted"] is True
        assert set(opp["primitive_ids"]) == {ssrf["id"], internal["id"]}
        assert set(opp["source_fact_ids"]) == {"f010", "f025"}

        # Planning event written & frontier_revision incremented
        events = conn.execute(select(t.investigation_planning_events)).mappings().all()
        assert len(events) == 1
        assert events[0]["source_kind"] == "chain_opportunity"
        assert events[0]["source_id"] == opp["opportunity_key"]
        rev = conn.scalar(
            select(t.investigation_projects.c.frontier_revision).where(
                t.investigation_projects.c.project_id == PID
            )
        )
        assert rev == 2

        # Re-running matcher does not duplicate planning events or bump revision
        second = prim.match_chains_for_project(conn, PID)
        assert len(second) == 1
        assert second[0].emitted is False
        assert conn.scalar(
            select(t.investigation_projects.c.frontier_revision).where(
                t.investigation_projects.c.project_id == PID
            )
        ) == 2

        # Matching a newly discovered internal asset via new_asset triggers another event
        asset_opps = prim.match_chains_for_project(
            conn,
            PID,
            new_asset={
                "id": "asset-meta",
                "kind": "ip",
                "label": "169.254.169.254:80",
                "identity": {"host": "169.254.169.254", "port": 80},
                "source_fact_id": "f030",
            },
        )
        assert len(asset_opps) == 1
        assert asset_opps[0].rule == "ssrf_to_internal_service"
        assert asset_opps[0].emitted is True
        assert set(asset_opps[0].source_fact_ids) == {"f010", "f030"}


def test_chain_rule_credential_to_admin_entry_and_verified_suppression(engine):
    with engine.begin() as conn:
        _insert_asset(
            conn,
            "asset-admin",
            "endpoint",
            "https://app.target.test/admin/console",
            {"host": "app.target.test", "port": 443, "path": "/admin/console"},
            fact_id="f040",
        )
        _insert_asset(
            conn,
            "asset-public",
            "endpoint",
            "https://app.target.test/about",
            {"host": "app.target.test", "port": 443, "path": "/about"},
            fact_id="f041",
        )

        cred = prim.record_primitive(
            conn,
            PID,
            kind="credential_or_secret",
            subtype="ops_token",
            summary="Found ops API token in JS bundle",
            attributes={"token_type": "bearer", "scope": "admin"},
            source_fact_id="f042",
        )
        opps = cred["chain_opportunities"]
        assert len(opps) == 1
        assert opps[0]["rule"] == "credential_to_admin_entry"
        assert opps[0]["asset_ids"] == ["asset-admin"]
        assert set(opps[0]["source_fact_ids"]) == {"f042", "f040"}

        # Once verified against asset-admin, matcher stops emitting it
        prim.mark_verified_target(conn, PID, cred["id"], "asset-admin")
        after = prim.match_chains_for_project(conn, PID)
        assert after == []


def test_chain_rule_object_pool_cross_identity_idor(engine):
    with engine.begin() as conn:
        # Publish Account B session in investigation_dast_identities
        conn.execute(
            insert(t.investigation_dast_identities).values(
                project_id=PID,
                account="B",
                site="https://app.target.test",
                published_version="v-b-1",
                http_portable=True,
                browser_portable=True,
                published_at=datetime.now(UTC),
            )
        )
        # Private Account A object pool
        obj_a = prim.record_primitive(
            conn,
            PID,
            kind="domain_object_pool",
            subtype="invoice_id",
            summary="Account A private invoice IDs INV-1001, INV-1002",
            attributes={"object_ids": ["INV-1001", "INV-1002"], "endpoint": "/api/invoices/{id}"},
            account_slot="A",
            asset_id="asset-invoices",
            source_fact_id="f050",
        )
        opps = obj_a["chain_opportunities"]
        assert len(opps) == 1
        assert opps[0]["rule"] == "object_pool_cross_identity_idor"
        assert opps[0]["primitive_ids"] == [obj_a["id"]]
        assert opps[0]["source_fact_ids"] == ["f050"]

        # Public object pool should NOT trigger cross-identity IDOR
        public_obj = prim.record_primitive(
            conn,
            PID,
            kind="domain_object_pool",
            subtype="catalog_id",
            summary="Public catalog product IDs",
            attributes={"object_ids": ["SKU-1"], "visibility": "public"},
            account_slot="A",
            source_fact_id="f051",
        )
        assert public_obj["chain_opportunities"] == []

        # Marking cross-identity verified suppresses further matches
        prim.mark_verified_target(conn, PID, obj_a["id"], "asset-invoices")
        assert prim.match_chains_for_project(conn, PID) == []


def test_chain_rule_gadget_chain_upload_and_file_read(engine):
    with engine.begin() as conn:
        _insert_asset(
            conn,
            "asset-render",
            "endpoint",
            "https://app.target.test/template/render.php",
            {"host": "app.target.test", "port": 443, "path": "/template/render.php"},
            fact_id="f060",
        )
        _insert_asset(
            conn,
            "asset-config",
            "endpoint",
            "https://app.target.test/config/application.yml",
            {"host": "app.target.test", "port": 443, "path": "/config/application.yml"},
            fact_id="f061",
        )

        upload = prim.record_primitive(
            conn,
            PID,
            kind="capability_gadget",
            subtype="file_upload_path",
            summary="Unrestricted upload writes files under /uploads/",
            attributes={"upload_dir": "/uploads/"},
            source_fact_id="f062",
        )
        assert any(
            o["rule"] == "gadget_chain" and "asset-render" in o["asset_ids"]
            for o in upload["chain_opportunities"]
        )

        file_read = prim.record_primitive(
            conn,
            PID,
            kind="capability_gadget",
            subtype="arbitrary_file_read",
            summary="Path traversal in /api/download?file=../../etc/passwd",
            attributes={"param": "file"},
            source_fact_id="f063",
        )
        assert any(
            o["rule"] == "gadget_chain" and "asset-config" in o["asset_ids"]
            for o in file_read["chain_opportunities"]
        )


def test_capability_flag_rollback_and_live_tool_handlers(engine):
    assert {spec["name"] for spec in prim.PRIMITIVE_TOOL_SPECS} == {
        "record_primitive",
        "list_primitives",
        "update_primitive",
    }
    with engine.begin() as conn:
        # Disable chain_matcher only: recording works, chain matching is bypassed
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == PID)
            .values(capability_flags_json={"primitive_graph": True, "chain_matcher": False})
        )
        res1 = prim.handle_primitive_tool(
            conn,
            PID,
            "record_primitive",
            {
                "kind": "capability_gadget",
                "subtype": "ssrf_sink",
                "summary": "SSRF on /fetch",
                "source_fact_id": "f070",
            },
        )
        assert res1["primitive"]["id"] == "p001"
        res2 = prim.handle_primitive_tool(
            conn,
            PID,
            "record_primitive",
            {
                "kind": "domain_object_pool",
                "subtype": "internal_host",
                "summary": "Internal redis 127.0.0.1:6379",
                "attributes": {"host": "127.0.0.1", "port": 6379},
                "source_fact_id": "f071",
            },
        )
        assert res2["chain_opportunities"] == []
        listed = prim.handle_primitive_tool(conn, PID, "list_primitives", {})
        assert listed["total"] == 2

        # Validation error raised as InvalidInput
        with pytest.raises(InvalidInput):
            prim.handle_primitive_tool(
                conn, PID, "record_primitive", {"kind": "bad", "subtype": "x", "summary": "y"}
            )

        # Disabling primitive_graph rejects live tool calls cleanly
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == PID)
            .values(capability_flags_json={"primitive_graph": False})
        )
        with pytest.raises(StateConflict):
            prim.handle_primitive_tool(conn, PID, "list_primitives", {})


def test_hot_pinning_and_decide_context_with_closed_steps(engine):
    with engine.begin() as conn:
        p1 = prim.record_primitive(
            conn,
            PID,
            kind="capability_gadget",
            subtype="ssrf_sink",
            summary="SSRF sink on /api/fetch",
            source_fact_id="f001",
        )
        p2 = prim.record_primitive(
            conn,
            PID,
            kind="domain_object_pool",
            subtype="internal_service",
            summary="Internal admin service 10.1.2.3:8080",
            attributes={"host": "10.1.2.3", "port": 8080},
            source_fact_id="f002",
        )
        active = prim.list_primitives(conn, PID)
        opps = p2["chain_opportunities"]

    detail = {
        "project_id": PID,
        "origin": {"id": "origin"},
        "goals": [{"id": "g1", "status": "active", "description": "find chains"}],
        "subgoals": [],
        "intents": [
            {
                "id": "i001",
                "goal_id": "g1",
                "description": "early recon",
                "from_facts": [],
                "produced": ["f001"],
                "concluded_at": "done",
                "execution": {"checkpoint": "found ssrf"},
            },
            {
                "id": "i002",
                "goal_id": "g1",
                "description": "later error inspection",
                "from_facts": [],
                "produced": ["f002"],
                "concluded_at": "done",
                "execution": {"checkpoint": "found internal service"},
            },
            {
                "id": "i003",
                "goal_id": "g1",
                "description": "unrelated static scan",
                "from_facts": [],
                "produced": ["f003"],
                "concluded_at": "done",
                "execution": {"checkpoint": "nothing interesting"},
            },
        ],
        "facts": [
            {"id": "f001", "claim": "ssrf sink"},
            {"id": "f002", "claim": "internal 10.1.2.3:8080"},
            {"id": "f003", "claim": "benign static file"},
        ],
        "hints": [],
        "primitives": active,
        "chain_opportunities": opps,
    }
    projection = heat_projection(
        detail,
        "g1",
        wake_sources=[{"kind": "chain_opportunity", "id": opps[0]["opportunity_key"]}],
    )
    assert [p["id"] for p in projection["pinned_primitives"]] == [p1["id"], p2["id"]]
    assert set(projection["hot_facts"]) == {"f001", "f002"}
    assert [c["branch_key"] for c in projection["cold_cards"]] == ["step:i003"]

    # Decide context helpers expose structured primitives, chain_opportunities, and wake enrichment
    assert primitives_summary(active)["total"] == 2
    assert chain_opportunities_summary(opps)["total"] == 1
    extras = decide_context_extras(detail, "g1")
    assert extras["primitives"]["total"] == 2
    assert extras["chain_opportunities"]["total"] == 1
    rendered_wake = wake_view(
        detail, [{"kind": "chain_opportunity", "id": opps[0]["opportunity_key"]}]
    )
    assert rendered_wake[0]["rule"] == "ssrf_to_internal_service"
    assert set(rendered_wake[0]["source_fact_ids"]) == {"f001", "f002"}


def test_non_ascii_chinese_subtype_and_url_path_remain_ascii_safe(engine):
    with engine.begin() as conn:
        # Chinese subtype with SSRF token normalizes to pure ASCII while preserving SSRF matching
        ssrf = prim.record_primitive(
            conn,
            PID,
            kind="capability_gadget",
            subtype="SSRF内网探测漏洞",
            summary="接口 /api/代理/抓取 存在服务端请求伪造",
            attributes={"endpoint": "/api/代理/抓取", "param": "url"},
            source_fact_id="f010",
        )
        assert ssrf["subtype"].isascii()
        assert len(ssrf["subtype"]) <= 64
        assert "ssrf" in ssrf["subtype"]

        # Pure Chinese subtype also normalizes deterministically to pure ASCII
        cred = prim.record_primitive(
            conn,
            PID,
            kind="credential_or_secret",
            subtype="管理员后台凭证",
            summary="捕获管理员会话",
            account_slot="A",
            source_fact_id="f011",
        )
        assert cred["subtype"].isascii()
        assert len(cred["subtype"]) <= 64

        # Asset with Chinese URL path + admin keyword triggers chain opportunity with pure-ASCII source_id
        opps = prim.match_chains_for_project(
            conn,
            PID,
            new_asset={
                "label": "https://app.test/admin/用户管理/列表",
                "kind": "endpoint",
                "attributes": {"admin": True},
            },
        )
        assert opps
        for opp in opps:
            assert opp.opportunity_key.isascii()
            assert len(opp.opportunity_key) <= 200

        # Persisted planning event source_id is guaranteed pure ASCII for MySQL ascii_bin
        source_ids = conn.scalars(
            select(t.investigation_planning_events.c.source_id).where(
                t.investigation_planning_events.c.project_id == PID
            )
        ).all()
        assert source_ids
        assert all(sid.isascii() for sid in source_ids)

        # Non-ASCII identifier fields raise InvalidInput instead of hitting MySQL 1267/1366
        with pytest.raises(InvalidInput):
            prim.record_primitive(
                conn,
                PID,
                kind="capability_gadget",
                subtype="ssrf_sink",
                summary="test",
                source_fact_id="事实001",
            )
        with pytest.raises(InvalidInput):
            prim.record_primitive(
                conn,
                PID,
                kind="credential_or_secret",
                subtype="jwt",
                summary="test",
                account_slot="账号A",
            )


def test_primitives_missing_schema_helper_does_not_swallow_connection_drop():
    from sqlalchemy.exc import OperationalError, ProgrammingError

    class _FakeOrig(Exception):
        def __init__(self, code, msg):
            self.args = (code, msg)

    assert prim._is_missing_schema_error(
        ProgrammingError("SELECT 1", {}, _FakeOrig(1146, "Table doesn't exist"))
    )
    assert not prim._is_missing_schema_error(
        OperationalError("SELECT 1", {}, _FakeOrig(2006, "MySQL server has gone away"))
    )
