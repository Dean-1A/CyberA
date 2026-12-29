"""Unit tests for P1-G1 (Unified Completion Summary) and P1-G2 (Offline Evidence Cards)."""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert
from sqlalchemy.pool import StaticPool

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes import projects as projects_routes
from cyber_agent.api.routes import reports as reports_routes
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.scope import reading_namespace
from cyber_agent.reports import storage
from cyber_agent.scenarios.investigation.completion_summary import (
    FACT_EVIDENCE_MAX_CHARS,
    build_completion_summaries,
    build_completion_summary,
    build_evidence_card,
)
from cyber_agent.scenarios.investigation.traffic_evidence import evidence_dir

NOW = datetime(2026, 5, 1, 12, 0, 0)
VALID_REPORT = (
    "# Report\n## Findings\n"
    + "Evidence confirms Finding #1 and f001 on the tested endpoint. " * 4
    + "\n## Fix\nEnforce authorization checks and retest.\n"
)


def _create_sqlite_schema(engine):
    metadata = MetaData()
    source_tables = (
        t.projects,
        t.security_findings,
        t.investigation_finding_context,
        t.investigation_finding_assets,
        t.investigation_finding_facts,
        t.investigation_finding_traffic,
        t.investigation_facts,
        t.investigation_fact_assets,
        t.investigation_intents,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_project_outcomes,
    )
    for source in source_tables:
        columns = []
        for column in source.c:
            kind = (
                Integer()
                if column.name in {"pk_id", "id"} and source.name == "security_findings"
                else Integer()
                if column.name == "pk_id"
                else column.type.as_generic()
            )
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(
                    column.name,
                    kind,
                    primary_key=column.primary_key,
                    autoincrement=(
                        source.name == "security_findings" and column.name == "id"
                    ),
                    nullable=True,
                )
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    _create_sqlite_schema(engine)

    @contextmanager
    def connection():
        with engine.connect() as conn:
            conn.info["cyber_agent_namespace"] = "local"
            yield conn

    database = SimpleNamespace(connection=connection, snapshot=connection, namespace="local")

    def fake_detail(project_id: str):
        from cyber_agent.core.projects.repository import get_project

        with database.connection() as conn:
            proj = get_project(conn, project_id)
        return {"project": proj, "intents": [], "facts": []}

    container = SimpleNamespace(
        database=database,
        coordinator=None,  # Strictly offline: no Dispatcher or LLM service.
        projects=SimpleNamespace(detail=fake_detail),
    )

    app = FastAPI()
    app.include_router(projects_routes.router)
    app.include_router(reports_routes.router)
    app.dependency_overrides[services] = lambda: container

    try:
        with TestClient(app) as client:
            yield SimpleNamespace(
                engine=engine,
                database=database,
                container=container,
                client=client,
                data_dir=tmp_path,
            )
    finally:
        engine.dispose()


def _pid(num: int) -> str:
    return f"proj_{num:032x}"


def add_project(env, project_id: str, status: str = "completed", *, owner: str = "local"):
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.projects).values(
                id=project_id,
                namespace=owner,
                project_type="dast",
                title=f"Project {project_id}",
                status=status,
                execution_seconds=120,
                created_at=NOW,
                updated_at=NOW,
            )
        )


def add_asset(
    env,
    project_id: str,
    asset_id: str,
    *,
    scope_status: str = "in_scope",
    role: str = "observed",
    kind: str = "endpoint",
    identity: dict | None = None,
):
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.investigation_assets).values(
                id=asset_id,
                namespace="local",
                realm_id="dast-shared",
                kind=kind,
                identity_version=1,
                identity_digest=hashlib.sha256(asset_id.encode()).hexdigest(),
                identity_json=identity or {"url": f"https://app.test/{asset_id}"},
                label=f"https://app.test/{asset_id}",
                created_at=NOW,
            )
        )
        conn.execute(
            insert(t.investigation_project_assets).values(
                project_id=project_id,
                asset_id=asset_id,
                role=role,
                scope_status=scope_status,
                first_seen_at=NOW,
                last_seen_at=NOW,
            )
        )


def add_fact(
    env,
    project_id: str,
    fact_id: str,
    *,
    claim: str = "Observed behavior",
    evidence: str | None = "HTTP/1.1 200 OK\nbody",
    asset_ids: list[str] | None = None,
    withdrawn: bool = False,
    withdrawn_reason: str | None = None,
    artifacts: list[dict] | None = None,
):
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.investigation_facts).values(
                id=fact_id,
                project_id=project_id,
                claim=claim,
                evidence=evidence,
                artifacts_json=artifacts,
                created_at=NOW,
                withdrawn_at=NOW if withdrawn else None,
                withdrawn_reason=withdrawn_reason,
            )
        )
        for asset_id in asset_ids or []:
            conn.execute(
                insert(t.investigation_fact_assets).values(
                    project_id=project_id,
                    fact_id=fact_id,
                    asset_id=asset_id,
                )
            )


def add_risk_entry(
    env,
    project_id: str,
    obs_id: str,
    asset_id: str,
    *,
    risk_area: str = "authz",
    outcome: str = "no_issue_found",
    gap: str | None = None,
):
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id=obs_id,
                project_id=project_id,
                asset_id=asset_id,
                run_id=f"{project_id}/g001/execute/i001",
                attempt=1,
                intent_id="i001",
                source_kind="agent_dimension_outcome",
                summary=f"{risk_area}: {outcome}",
                attributes_json={
                    "risk_area": risk_area,
                    "outcome": outcome,
                    "gap": gap,
                },
                created_at=NOW,
            )
        )


def add_completion_intent(env, project_id: str, intent_id: str, outcome: str):
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.investigation_intents).values(
                id=intent_id,
                project_id=project_id,
                to_fact_id="goal",
                goal_id="g001",
                description="Complete investigation",
                creator="agent",
                execution_json={"completion": {"outcome": outcome}},
                created_at=NOW,
                concluded_at=NOW,
            )
        )


def add_finding(
    env,
    project_id: str,
    *,
    finding_id: int,
    title: str = "IDOR on /api/orders",
    severity: str = "high",
    threat_class: str = "idor",
    poe_level: int = 3,
    verification_status: str = "verified",
    details: dict | None = None,
    fact_ids: list[str] | None = None,
    asset_ids: list[str] | None = None,
):
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.security_findings).values(
                id=finding_id,
                project_id=project_id,
                finding_key=f"key-{project_id}-{finding_id}",
                title=title,
                threat_class=threat_class,
                severity=severity,
                poe_level=poe_level,
                verification_status=verification_status,
                cwe_ids_json=["CWE-639"],
                risk_summary="Cross-tenant object access",
                report="# Full report",
                created_at=NOW,
                updated_at=NOW,
            )
        )
        conn.execute(
            insert(t.investigation_finding_context).values(
                finding_id=finding_id,
                project_id=project_id,
                goal_id="g001",
                details_json=details or {"location": "/api/orders/42", "mechanism": "Missing owner check"},
            )
        )
        for fact_id in fact_ids or []:
            conn.execute(
                insert(t.investigation_finding_facts).values(
                    project_id=project_id,
                    finding_id=finding_id,
                    fact_id=fact_id,
                )
            )
        for asset_id in asset_ids or []:
            conn.execute(
                insert(t.investigation_finding_assets).values(
                    project_id=project_id,
                    finding_id=finding_id,
                    asset_id=asset_id,
                )
            )


def add_traffic_snapshot(
    env,
    project_id: str,
    finding_id: int,
    traffic_id: str,
    *,
    req_head: str = "GET /api/orders/42 HTTP/1.1\r\nHost: app.test\r\nCookie: sid=SECRET_COOKIE_VAL\r\nAuthorization: Bearer TOP_SECRET_JWT\r\nX-Api-Key: RAW_API_KEY\r\n",
    req_body: bytes = b"",
    resp_head: str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=NEXT_SECRET; HttpOnly\r\n",
    resp_body: bytes = b'{"order_id":42,"owner":"victim"}',
    write_bodies: bool = True,
    role: str = "proof",
    note: str = "Proves cross-account read",
    position: int = 1,
):
    req_sha = hashlib.sha256(req_body).hexdigest()
    resp_sha = hashlib.sha256(resp_body).hexdigest()
    if write_bodies:
        for digest, payload in ((req_sha, req_body), (resp_sha, resp_body)):
            if not payload:
                continue
            path = evidence_dir(project_id) / digest[:2] / digest
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.investigation_finding_traffic).values(
                project_id=project_id,
                finding_id=finding_id,
                position=position,
                traffic_id=traffic_id,
                evidence_role=role,
                evidence_note=note,
                run_id=f"{project_id}/g001/execute/i001",
                captured_at=1710000000,
                http_method="GET",
                url="https://app.test/api/orders/42",
                http_status=200,
                content_type="application/json",
                request_head=req_head,
                request_sha256=req_sha,
                request_bytes=len(req_body),
                response_head=resp_head,
                response_sha256=resp_sha,
                response_bytes=len(resp_body),
                created_at=NOW,
            )
        )


# -- P1-G1: Unified Completion Summary & Coverage Denominator -----------------


def test_completion_summary_empty_ledger(env):
    pid = "proj_empty_ledger"
    add_project(env, pid, status="completed")
    with env.database.connection() as conn:
        summary = build_completion_summary(conn, {"id": pid, "status": "completed"})
    assert summary["run_status"] == "completed"
    assert summary["outcome_category"] == "empty_ledger"
    assert summary["ledger_empty"] is True
    assert summary["reported_count"] == 0
    assert summary["machine_reproduced_count"] == 0
    assert summary["human_confirmed_count"] == 0
    assert summary["coverage_gaps"] == 0
    assert summary["denominator_scope"]["in_scope_assets"] == 0
    assert summary["denominator_scope"]["risk_entries"] == 0
    assert "空台账" in summary["denominator_scope"]["scope_label"]


def test_completion_summary_zero_reported_with_non_empty_ledger(env):
    pid = "proj_zero_reported"
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    add_asset(env, pid, "a2", scope_status="in_scope")
    add_asset(env, pid, "a3", scope_status="out_of_scope")
    add_fact(env, pid, "f001", claim="Tested a1", asset_ids=["a1"])
    add_risk_entry(env, pid, "obs1", "a1", risk_area="authz", outcome="no_issue_found")
    add_completion_intent(env, pid, "i009", "converged_no_findings")

    with env.database.connection() as conn:
        summary = build_completion_summary(conn, {"id": pid, "status": "completed"})
    assert summary["goal_outcome"] == "converged_no_findings"
    assert summary["outcome_category"] == "zero_reported"
    assert summary["ledger_empty"] is False
    assert summary["reported_count"] == 0
    assert summary["coverage_gaps"] == 0
    assert summary["denominator_scope"]["in_scope_assets"] == 2
    assert summary["denominator_scope"]["total_assets"] == 3
    assert summary["denominator_scope"]["tested_assets"] == 1
    assert summary["denominator_scope"]["risk_entries"] == 1


def test_completion_summary_reported_zero_verified_and_excludes_false_positive(env):
    pid = "proj_unverified"
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    add_finding(
        env,
        pid,
        finding_id=10,
        verification_status="unverified",
        poe_level=1,
        details={"verification_note": "Needs second account"},
    )
    add_finding(
        env,
        pid,
        finding_id=11,
        verification_status="false_positive",
        poe_level=0,
        details={"human_review_status": "confirmed"},
    )
    add_completion_intent(env, pid, "i009", "converged")

    with env.database.connection() as conn:
        summary = build_completion_summary(conn, {"id": pid, "status": "completed"})
    assert summary["outcome_category"] == "reported_zero_verified"
    assert summary["reported_count"] == 1
    assert summary["machine_reproduced_count"] == 0
    assert summary["human_confirmed_count"] == 0  # false_positive excluded


def test_completion_summary_achieved_with_gaps(env):
    pid = "proj_gaps"
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    add_finding(
        env,
        pid,
        finding_id=20,
        verification_status="verified",
        poe_level=3,
    )
    add_risk_entry(
        env,
        pid,
        "obs-gap",
        "a1",
        risk_area="idor",
        outcome="needs_followup",
        gap="Missing secondary tenant account",
    )
    add_completion_intent(env, pid, "i010", "goal_met")

    with env.database.connection() as conn:
        summary = build_completion_summary(conn, {"id": pid, "status": "completed"})
    assert summary["goal_outcome"] == "goal_met"
    assert summary["outcome_category"] == "achieved_with_gaps"
    assert summary["reported_count"] == 1
    assert summary["machine_reproduced_count"] == 1
    assert summary["coverage_gaps"] == 1


def test_completion_summary_verified_complete_and_human_confirmed_sources(env):
    pid = "proj_verified_complete"
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    add_fact(env, pid, "f001", claim="Verified exploit", asset_ids=["a1"])
    add_risk_entry(env, pid, "obs1", "a1", risk_area="sqli", outcome="finding_reported")
    # Finding 30 verified via verification_status, confirmed via details_json
    add_finding(
        env,
        pid,
        finding_id=30,
        verification_status="verified",
        details={"human_review_status": "confirmed"},
    )
    # Finding 31 verified via details_json.machine_reproduced, confirmed via project_outcomes
    add_finding(
        env,
        pid,
        finding_id=31,
        verification_status="unverified",
        details={"machine_reproduced": True},
    )
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.investigation_project_outcomes).values(
                project_id=pid,
                version=1,
                run_status="completed",
                goal_outcome="goal_met",
                summary_json={},
                finding_reviews_json={
                    "30": {"status": "confirmed"},  # duplicate with details_json
                    "31": {"status": "confirmed"},
                },
                created_by="reviewer",
                created_at=NOW,
            )
        )
    add_completion_intent(env, pid, "i020", "goal_met")

    with env.database.connection() as conn:
        summary = build_completion_summary(conn, {"id": pid, "status": "completed"})
        batch = build_completion_summaries(conn, [{"id": pid, "status": "completed"}])[pid]

    assert summary == batch
    assert summary["goal_outcome"] == "goal_met"
    assert summary["outcome_category"] == "verified_complete"
    assert summary["reported_count"] == 2
    assert summary["machine_reproduced_count"] == 2
    assert summary["human_confirmed_count"] == 2
    assert summary["coverage_gaps"] == 0
    assert summary["ledger_empty"] is False


def test_completion_summary_in_progress_timed_out_failed(env):
    for pid, status, expected_goal, expected_cat in (
        ("proj_active", "active", "in_progress", "in_progress"),
        ("proj_timeout", "timed_out", "timed_out", "empty_ledger"),
        ("proj_failed", "failed", "failed", "empty_ledger"),
    ):
        add_project(env, pid, status=status)
        with env.database.connection() as conn:
            summary = build_completion_summary(conn, {"id": pid, "status": status})
        assert summary["run_status"] == status
        assert summary["goal_outcome"] == expected_goal
        assert summary["outcome_category"] == expected_cat


def test_unified_summary_consistent_across_list_detail_and_saved_report(env):
    pid = _pid(100)
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    add_fact(env, pid, "f001", claim="Confirmed", asset_ids=["a1"])
    add_risk_entry(env, pid, "obs1", "a1", risk_area="xss", outcome="finding_reported")
    add_finding(env, pid, finding_id=40, verification_status="verified")
    add_completion_intent(env, pid, "i005", "converged")
    storage.save_report(pid, VALID_REPORT, "model-x", namespace="local")

    list_resp = env.client.get("/api/projects")
    assert list_resp.status_code == 200
    list_item = next(item for item in list_resp.json() if item["id"] == pid)

    detail_resp = env.client.get(f"/api/projects/{pid}")
    assert detail_resp.status_code == 200

    saved_resp = env.client.get(f"/api/projects/{pid}/report/final/saved")
    assert saved_resp.status_code == 200

    expected = list_item["completion_summary"]
    assert detail_resp.json()["completion_summary"] == expected
    assert saved_resp.json()["completion_summary"] == expected
    assert expected["outcome_category"] == "verified_complete"
    assert expected["reported_count"] == 1
    assert expected["machine_reproduced_count"] == 1


# -- P1-G2: Offline Report Evidence Cards & Isolation -------------------------


def test_finding_evidence_card_aggregates_redacts_and_tracks_truncation(env):
    pid = _pid(101)
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    add_fact(
        env,
        pid,
        "f001",
        claim="Account B accessed Account A order",
        evidence="Authorization: Bearer FACT_SECRET\nOrder 42 returned",
        asset_ids=["a1"],
    )
    add_finding(
        env,
        pid,
        finding_id=50,
        title="Broken Object Level Authorization",
        severity="high",
        verification_status="verified",
        fact_ids=["f001"],
        asset_ids=["a1"],
    )
    big_body = ("A" * 5000).encode()
    add_traffic_snapshot(env, pid, 50, "1-deadbeef", resp_body=big_body)

    resp = env.client.get(f"/api/projects/{pid}/report/evidence-card?kind=finding&id=50")
    assert resp.status_code == 200
    card = resp.json()
    assert card["kind"] == "finding"
    assert card["finding_id"] == 50
    assert card["verification_status"] == "verified"
    assert card["machine_reproduced"] is True
    assert card["asset_ids"] == ["a1"]
    assert len(card["facts"]) == 1
    assert card["facts"][0]["fact_id"] == "f001"
    # Sensitive headers redacted in both traffic snapshots and fact evidence
    raw_json = resp.text
    for secret in ("SECRET_COOKIE_VAL", "TOP_SECRET_JWT", "RAW_API_KEY", "NEXT_SECRET", "FACT_SECRET"):
        assert secret not in raw_json
    assert "<redacted>" in raw_json
    # Large response body marks truncation explicitly
    assert card["truncated"] is True
    assert card["traffic_snapshots"][0]["response_truncated"] is True
    assert card["traffic_snapshots"][0]["truncated"] is True
    assert card["missing_reason"] is None
    assert card["source_target"]["path"] == f"/projects/{pid}/findings?finding=50"


def test_finding_evidence_card_marks_missing_traffic_body_and_missing_snapshots(env):
    pid = _pid(102)
    add_project(env, pid, status="completed")
    add_finding(env, pid, finding_id=60, verification_status="unverified")
    # Snapshot row without body file on disk
    add_traffic_snapshot(
        env,
        pid,
        60,
        "2-cafebabe",
        resp_body=b"missing-on-disk",
        write_bodies=False,
    )

    resp = env.client.get(f"/api/projects/{pid}/report/evidence-card?kind=finding&id=60")
    assert resp.status_code == 200
    card = resp.json()
    snap = card["traffic_snapshots"][0]
    assert snap["missing_reason"] is not None
    assert "缺失" in snap["missing_reason"]
    assert "SECRET_COOKIE_VAL" not in (snap["request_head"] or "")
    assert card["missing_reason"] is not None
    assert any("未关联支撑事实" in reason for reason in card["missing_reasons"])


def test_fact_evidence_card_truncation_withdrawn_and_missing_markers(env):
    pid = _pid(103)
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    long_evidence = "Cookie: session=MY_SECRET\n" + ("x" * (FACT_EVIDENCE_MAX_CHARS + 500))
    add_fact(
        env,
        pid,
        "f001",
        claim="Long evidence fact",
        evidence=long_evidence,
        asset_ids=["a1"],
        withdrawn=True,
        withdrawn_reason="Superseded by f002",
        artifacts=[{"name": "trace.txt"}],
    )
    add_fact(
        env,
        pid,
        "f002",
        claim="Empty evidence fact",
        evidence="",
    )

    r1 = env.client.get(f"/api/projects/{pid}/report/evidence-card?kind=fact&id=f001")
    assert r1.status_code == 200
    c1 = r1.json()
    assert c1["kind"] == "fact"
    assert c1["withdrawn"] is True
    assert c1["withdrawn_reason"] == "Superseded by f002"
    assert c1["truncated"] is True
    assert c1["asset_ids"] == ["a1"]
    assert c1["artifacts"] == [{"name": "trace.txt"}]
    assert "MY_SECRET" not in (c1["evidence"] or "")
    assert "<redacted>" in (c1["evidence"] or "")
    assert c1["source_target"]["path"] == f"/projects/{pid}/investigation?node=f001"

    r2 = env.client.get(f"/api/projects/{pid}/report/evidence-card?kind=fact&id=f002")
    assert r2.status_code == 200
    c2 = r2.json()
    assert c2["truncated"] is False
    assert c2["missing_reason"] is not None
    assert "未记录原始证据文本" in c2["missing_reason"]


def test_evidence_card_strict_cross_project_isolation_and_historical_read_only(env):
    pid_a, pid_b, pid_hist = _pid(201), _pid(202), _pid(203)
    add_project(env, pid_a, status="completed")
    add_project(env, pid_b, status="completed")
    add_project(env, pid_hist, status="completed", owner="foreign")

    add_finding(env, pid_b, finding_id=77, title="Secret B finding")
    add_fact(env, pid_b, "f099", claim="Secret B fact", evidence="B only")
    add_fact(env, pid_hist, "f001", claim="Historical fact", evidence="Archived proof")

    # Cross-project Finding & Fact lookup strictly fail with 404 / LookupError
    assert (
        env.client.get(
            f"/api/projects/{pid_a}/report/evidence-card?kind=finding&id=77"
        ).status_code
        == 404
    )
    assert (
        env.client.get(
            f"/api/projects/{pid_a}/report/evidence-card?kind=fact&id=f099"
        ).status_code
        == 404
    )
    with env.database.connection() as conn:
        with pytest.raises(LookupError):
            build_evidence_card(conn, pid_a, kind="finding", ref_id="77")
        with pytest.raises(LookupError):
            build_evidence_card(conn, pid_a, kind="fact", ref_id="f099")

    # Historical read-only namespace works completely offline (coordinator=None)
    with reading_namespace("foreign"):
        resp = env.client.get(
            f"/api/projects/{pid_hist}/report/evidence-card?kind=fact&id=f001"
        )
    assert resp.status_code == 200
    assert resp.json()["claim"] == "Historical fact"


def test_completion_summary_reads_nested_human_review_status_and_latest_outcome_only(env):
    from cyber_agent.scenarios.investigation import project_outcomes as po

    pid = _pid(301)
    add_project(env, pid, status="completed")
    add_asset(env, pid, "a1", scope_status="in_scope")
    add_finding(env, pid, finding_id=101, verification_status="verified")
    add_finding(env, pid, finding_id=102, verification_status="verified")

    with env.engine.begin() as conn:
        conn.info["cyber_agent_namespace"] = "local"
        # V1: finding 101 confirmed via legacy top-level, finding 102 pending
        po.create_outcome_snapshot(
            conn,
            pid,
            run_status="completed",
            goal_outcome="goal_met",
            summary={},
            finding_reviews={
                "101": {"machine_reproduced": True},
                "102": {"machine_reproduced": True},
            },
        )
        # V2 & V3: mark viewed + human confirm finding 101 using nested human_review.status
        po.mark_evidence_viewed(conn, pid, 101, viewer="lead")
        po.record_human_review(
            conn, pid, 101, reviewer="lead", status="confirmed", note="Verified PoC"
        )
        # V4 & V5: reject finding 102
        po.mark_evidence_viewed(conn, pid, 102, viewer="lead")
        po.record_human_review(
            conn, pid, 102, reviewer="lead", status="rejected", note="Not exploitable"
        )

    with env.database.connection() as conn:
        single = build_completion_summary(conn, {"id": pid, "status": "completed"})
        batch = build_completion_summaries(conn, [{"id": pid, "status": "completed"}])[pid]

    assert single == batch
    assert single["human_confirmed_count"] == 1
    for fid, expected in ((101, "confirmed"), (102, "rejected")):
        response = env.client.get(
            f"/api/projects/{pid}/report/evidence-card?kind=finding&id={fid}"
        )
        assert response.status_code == 200
        assert response.json()["human_review_status"] == expected


def test_review_reversal_supersedes_legacy_details_and_ignores_orphan_rows(env):
    pid = _pid(302)
    add_project(env, pid)
    for fid in (103, 104, 105):
        add_finding(env, pid, finding_id=fid, details={"human_review_status": "confirmed"})
    add_finding(env, pid, finding_id=106, verification_status="false_positive")
    with env.engine.begin() as conn:
        for version, reviews in (
            (1, {"103": {"status": "confirmed"}}),
            (2, {
                "#103": {"status": "confirmed", "human_review": {"status": "rejected"}},
                "104": {"human_review": {"status": "needs_more_evidence"}},
                "106": {"status": "confirmed"},
                "999": "confirmed",
            }),
        ):
            conn.execute(
                insert(t.investigation_project_outcomes).values(
                    project_id=pid, version=version, run_status="completed",
                    goal_outcome="goal_met", summary_json={}, finding_reviews_json=reviews,
                    created_by="reviewer", created_at=NOW,
                )
            )
    project = {"id": pid, "status": "completed"}
    with env.database.connection() as conn:
        single = build_completion_summary(conn, project)
        assert single == build_completion_summaries(conn, [project])[pid]
        assert single["reported_count"] == 3
        assert single["human_confirmed_count"] == 1
        for fid, status in ((103, "rejected"), (104, "needs_more_evidence"), (105, "confirmed")):
            card = build_evidence_card(conn, pid, kind="finding", ref_id=str(fid))
            assert card["human_review_status"] == status


def test_legacy_review_list_preserves_explicit_pending_and_ignores_invalid_rows(env):
    pid = _pid(305)
    add_project(env, pid)
    add_finding(env, pid, finding_id=107, details={"human_review_status": "confirmed"})
    add_finding(env, pid, finding_id=108)
    add_finding(env, pid, finding_id=109)
    reviews = [
        {"finding_id": "#107", "confirmed": True, "human_review": {"status": "pending"}},
        {"id": "108", "confirmed": True},
        {"finding_id": 109, "human_review_status": "confirmed"},
        {"id": "unknown", "confirmed": True},
        {"status": "confirmed"},
        None,
    ]
    with env.engine.begin() as conn:
        conn.execute(
            insert(t.investigation_project_outcomes).values(
                project_id=pid, version=1, run_status="completed",
                goal_outcome="goal_met", summary_json={}, finding_reviews_json=reviews,
                created_by="reviewer", created_at=NOW,
            )
        )
    project = {"id": pid, "status": "completed"}
    with env.database.snapshot() as conn:
        summary = build_completion_summary(conn, project)
        assert summary == build_completion_summaries(conn, [project])[pid]
        assert summary["human_confirmed_count"] == 2
        card = build_evidence_card(conn, pid, kind="finding", ref_id="107")
        assert card["human_review_status"] == "pending"


def test_batch_denominators_deduplicate_origins_and_keep_projects_separate(env):
    first, second = _pid(303), _pid(304)
    address = {"host": "example.test", "port": 443}
    for pid in (first, second):
        add_project(env, pid)
    for i, scheme in enumerate(("http", "https")):
        add_asset(env, first, f"web{i}", kind="web_origin", identity={**address, "scheme": scheme})
    for idx, (pid, transport) in enumerate(((first, "tcp"), (first, "udp"), (second, "tcp"))):
        add_asset(env, pid, f"svc{idx}", kind="service", identity={**address, "transport": transport})
    add_asset(env, second, "endpoint2")
    add_fact(env, first, "f010", asset_ids=["svc0", "svc1", "web1"])
    add_fact(env, second, "f011", asset_ids=["svc2"])
    projects = [{"id": pid, "status": "completed"} for pid in (first, second)]
    with env.database.connection() as conn:
        batch = build_completion_summaries(conn, projects)
        for project, expected in zip(projects, [(3, 4, 2), (2, 2, 1)], strict=True):
            summary = batch[project["id"]]
            assert summary == build_completion_summary(conn, project)
            scope = summary["denominator_scope"]
            assert (scope["in_scope_assets"], scope["total_assets"], scope["tested_assets"]) == expected


def test_completion_summaries_batch_avoids_n_plus_one_queries(env):
    from sqlalchemy import event

    pids = []
    for idx in range(1, 11):
        pid = _pid(400 + idx)
        pids.append(pid)
        add_project(env, pid, status="completed")
        add_asset(env, pid, f"a-{idx}-1", scope_status="in_scope")
        add_asset(env, pid, f"a-{idx}-2", scope_status="in_scope")
        add_fact(env, pid, f"f-{idx}", claim="Verified", asset_ids=[f"a-{idx}-1"])

    statements_2: list[str] = []
    statements_10: list[str] = []

    def make_recorder(bucket):
        def _record(_conn, _cursor, statement, _params, _ctx, _many):
            bucket.append(statement)

        return _record

    with env.database.connection() as conn:
        rec2 = make_recorder(statements_2)
        event.listen(env.engine, "before_cursor_execute", rec2)
        try:
            res2 = build_completion_summaries(
                conn, [{"id": p, "status": "completed"} for p in pids[:2]]
            )
        finally:
            event.remove(env.engine, "before_cursor_execute", rec2)

        rec10 = make_recorder(statements_10)
        event.listen(env.engine, "before_cursor_execute", rec10)
        try:
            res10 = build_completion_summaries(
                conn, [{"id": p, "status": "completed"} for p in pids]
            )
        finally:
            event.remove(env.engine, "before_cursor_execute", rec10)

    # Constant query count independent of number of projects (zero N+1!)
    assert len(statements_10) == len(statements_2)
    assert len(statements_10) <= 8
    for pid in pids:
        assert res10[pid]["denominator_scope"]["in_scope_assets"] == 2
        assert res10[pid]["denominator_scope"]["tested_assets"] == 1
    assert res2[pids[0]] == res10[pids[0]]


def test_completion_summary_dast_target_denominator_semantics(env):
    pid = _pid(501)
    add_project(env, pid, status="completed")
    # Target assets: 1 endpoint (tested) + 1 web_origin (untested)
    add_asset(env, pid, "ep-1", scope_status="in_scope", role="observed", kind="endpoint")
    add_asset(env, pid, "wo-1", scope_status="in_scope", role="observed", kind="web_origin")
    # Excluded roles: imported & passive
    add_asset(env, pid, "imp-1", scope_status="in_scope", role="imported", kind="endpoint")
    add_asset(env, pid, "pas-1", scope_status="in_scope", role="passive", kind="endpoint")
    # Recon-only domain/ip should be excluded when web_origin/endpoint targets exist
    add_asset(env, pid, "dom-1", scope_status="in_scope", role="observed", kind="domain")
    add_asset(env, pid, "ip-1", scope_status="in_scope", role="observed", kind="ip")
    add_fact(env, pid, "f001", claim="Tested ep-1 and dom-1", asset_ids=["ep-1", "dom-1"])

    with env.database.connection() as conn:
        single = build_completion_summary(conn, {"id": pid, "status": "completed"})
        batch = build_completion_summaries(conn, [{"id": pid, "status": "completed"}])[pid]

    assert single == batch
    assert single["denominator_scope"]["in_scope_assets"] == 2
    assert single["denominator_scope"]["tested_assets"] == 1
    assert single["denominator_scope"]["total_assets"] == 6


def test_completion_summary_does_not_swallow_mysql_connection_errors():
    from sqlalchemy.exc import OperationalError, ProgrammingError

    from cyber_agent.scenarios.investigation.completion_summary import (
        _is_missing_schema_error,
    )

    class _FakeOrig(Exception):
        def __init__(self, code, msg):
            self.args = (code, msg)

    # Missing table/column errors ARE caught
    assert _is_missing_schema_error(
        ProgrammingError("SELECT 1", {}, _FakeOrig(1146, "Table doesn't exist"))
    )
    assert _is_missing_schema_error(
        ProgrammingError("SELECT 1", {}, _FakeOrig(1054, "Unknown column"))
    )
    assert _is_missing_schema_error(
        OperationalError("SELECT 1", {}, Exception("no such table: foo"))
    )
    # Connection drops & timeouts MUST NOT be swallowed
    assert not _is_missing_schema_error(
        OperationalError("SELECT 1", {}, _FakeOrig(2006, "MySQL server has gone away"))
    )
    assert not _is_missing_schema_error(
        OperationalError("SELECT 1", {}, _FakeOrig(2013, "Lost connection during query"))
    )
