"""Unit tests for P3-G2: Versioned ProjectOutcome & evidence-first review / retest state machine."""

from __future__ import annotations

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.core.errors import DomainError, ResourceMissing, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import project_outcomes as po

PROJECT_A = "proj_outcome_a"
PROJECT_B = "proj_outcome_b"


@pytest.fixture
def engine():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    source = t.investigation_project_outcomes
    columns, constraints = [], []
    for col in source.c:
        col_type = Integer() if col.name == "pk_id" else col.type.as_generic()
        if hasattr(col_type, "collation"):
            col_type.collation = None
        columns.append(
            Column(
                col.name,
                col_type,
                primary_key=col.primary_key,
                nullable=True,
            )
        )
    for constraint in source.constraints:
        if isinstance(constraint, UniqueConstraint) and len(constraint.columns) > 1:
            constraints.append(
                UniqueConstraint(
                    *[c.name for c in constraint.columns],
                    name=constraint.name,
                )
            )
    Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(eng)
    return eng


def test_reopen_and_recomplete_preserves_v1_and_appends_v2(engine):
    with engine.begin() as conn:
        assert po.get_outcome(conn, PROJECT_A) is None
        assert po.list_outcomes(conn, PROJECT_A) == []

        v1 = po.create_outcome_snapshot(
            conn,
            PROJECT_A,
            run_status="completed",
            goal_outcome="achieved",
            summary={"headline": "Initial completion", "finding_ids": [1]},
            finding_reviews={
                "1": {
                    "machine_reproduced": True,
                    "machine_reproduced_at": "2026-01-01T00:00:00+00:00",
                    "skeptic_verdict": "reproduced",
                }
            },
            reason="completion",
            created_by="system",
        )
        assert v1["version"] == 1
        assert v1["parent_version"] is None
        assert v1["finding_reviews"]["1"]["machine_reproduced"] is True
        assert v1["finding_reviews"]["1"]["human_review"]["status"] == "pending"
        assert v1["finding_reviews"]["1"]["human_review"]["evidence_viewed_first"] is False
        assert v1["finding_reviews"]["1"]["retest"]["status"] == "not_retested"

        # Reopen and re-complete: V1 must remain untouched while V2 is appended
        v2 = po.create_outcome_snapshot(
            conn,
            PROJECT_A,
            run_status="completed",
            goal_outcome="achieved_after_reopen",
            summary={"headline": "Second completion", "finding_ids": [1, 2]},
            finding_reviews={
                "1": {"machine_reproduced": True, "skeptic_verdict": "reproduced"},
                "2": {"machine_reproduced": False, "skeptic_verdict": "inconclusive"},
            },
            reason="reopen_recomplete",
            created_by="operator",
        )
        assert v2["version"] == 2
        assert v2["parent_version"] == 1

        # Verify V1 was never mutated
        loaded_v1 = po.get_outcome(conn, PROJECT_A, version=1)
        assert loaded_v1 == v1
        assert loaded_v1["summary"]["headline"] == "Initial completion"
        assert set(loaded_v1["finding_reviews"].keys()) == {"1"}

        # Latest returns V2; list returns [V1, V2]
        assert po.get_outcome(conn, PROJECT_A) == v2
        assert [o["version"] for o in po.list_outcomes(conn, PROJECT_A)] == [1, 2]

        # Project B is completely isolated
        assert po.get_outcome(conn, PROJECT_B) is None
        b_v1 = po.create_outcome_snapshot(
            conn,
            PROJECT_B,
            run_status="completed",
            goal_outcome="no_findings",
            summary={"headline": "Project B"},
        )
        assert b_v1["version"] == 1
        assert b_v1["parent_version"] is None


def test_evidence_first_gate_enforced_for_human_review(engine):
    with engine.begin() as conn:
        po.create_outcome_snapshot(
            conn,
            PROJECT_A,
            run_status="completed",
            goal_outcome="achieved",
            summary={"headline": "Done"},
            finding_reviews={
                "10": {
                    "machine_reproduced": True,
                    "skeptic_verdict": "reproduced",
                }
            },
        )

        # Attempting human review BEFORE viewing raw evidence must fail with DomainError & ValueError
        with pytest.raises(po.EvidenceNotViewedError) as exc_info:
            po.record_human_review(
                conn,
                PROJECT_A,
                10,
                reviewer="alice",
                status="confirmed",
                note="Looks real",
            )
        assert isinstance(exc_info.value, DomainError)
        assert isinstance(exc_info.value, StateConflict)
        assert isinstance(exc_info.value, ValueError)
        # Failed attempt must NOT append a new version
        assert len(po.list_outcomes(conn, PROJECT_A)) == 1

        # Mark raw evidence viewed -> appends V2 preserving V1
        v2 = po.mark_evidence_viewed(conn, PROJECT_A, 10, viewer="alice")
        assert v2["version"] == 2
        assert v2["parent_version"] == 1
        hr2 = v2["finding_reviews"]["10"]["human_review"]
        assert hr2["evidence_viewed_first"] is True
        assert hr2["evidence_viewed_at"] is not None
        assert hr2["status"] == "pending"

        # Now human review succeeds -> appends V3 preserving V1 & V2
        v3 = po.record_human_review(
            conn,
            PROJECT_A,
            10,
            reviewer="alice",
            status="confirmed",
            note="Verified raw HTTP request/response",
        )
        assert v3["version"] == 3
        assert v3["parent_version"] == 2
        hr3 = v3["finding_reviews"]["10"]["human_review"]
        assert hr3["status"] == "confirmed"
        assert hr3["evidence_viewed_first"] is True
        assert hr3["reviewer"] == "alice"
        assert hr3["note"] == "Verified raw HTTP request/response"
        assert hr3["decided_at"] is not None

        # Prior versions stay strictly immutable
        assert po.get_outcome(conn, PROJECT_A, version=1)["finding_reviews"]["10"]["human_review"]["evidence_viewed_first"] is False
        assert po.get_outcome(conn, PROJECT_A, version=2)["finding_reviews"]["10"]["human_review"]["status"] == "pending"


def test_human_review_opt_out_of_evidence_first_keeps_flag_false(engine):
    with engine.begin() as conn:
        po.create_outcome_snapshot(
            conn,
            PROJECT_A,
            run_status="completed",
            goal_outcome="achieved",
            summary={"headline": "Done"},
            finding_reviews={"7": {"machine_reproduced": False}},
        )
        v2 = po.record_human_review(
            conn,
            PROJECT_A,
            7,
            reviewer="bob",
            status="needs_more_evidence",
            note="Requesting extra replay",
            require_evidence_first=False,
        )
        assert v2["version"] == 2
        assert v2["finding_reviews"]["7"]["human_review"]["status"] == "needs_more_evidence"
        assert v2["finding_reviews"]["7"]["human_review"]["evidence_viewed_first"] is False


def test_orthogonal_dimensions_machine_human_retest_never_overwrite_each_other(engine):
    with engine.begin() as conn:
        po.create_outcome_snapshot(
            conn,
            PROJECT_A,
            run_status="completed",
            goal_outcome="achieved",
            summary={"headline": "Completed"},
            finding_reviews={
                "42": {
                    "machine_reproduced": True,
                    "machine_reproduced_at": "2026-02-01T10:00:00+00:00",
                    "skeptic_verdict": "confirmed_cross_account",
                }
            },
        )
        po.mark_evidence_viewed(conn, PROJECT_A, 42, viewer="sec-lead")
        v3 = po.record_human_review(
            conn,
            PROJECT_A,
            42,
            reviewer="sec-lead",
            status="confirmed",
            note="Confirmed IDOR across account A and B",
        )
        # Machine reproduction & retest untouched by human review
        assert v3["finding_reviews"]["42"]["machine_reproduced"] is True
        assert v3["finding_reviews"]["42"]["skeptic_verdict"] == "confirmed_cross_account"
        assert v3["finding_reviews"]["42"]["retest"]["status"] == "not_retested"

        # First retest: still_present -> appends V4
        v4 = po.record_retest_status(
            conn,
            PROJECT_A,
            42,
            status="still_present",
            retest_run_id="run_retest_1",
            note="Fix incomplete on PATCH handler",
            updated_by="qa-bot",
        )
        assert v4["version"] == 4
        assert v4["parent_version"] == 3
        f4 = v4["finding_reviews"]["42"]
        assert f4["retest"]["status"] == "still_present"
        assert f4["retest"]["retest_run_id"] == "run_retest_1"
        assert f4["retest"]["updated_at"] is not None
        assert f4["retest"]["note"] == "Fix incomplete on PATCH handler"
        # Machine reproduction and human review preserved verbatim
        assert f4["machine_reproduced"] is True
        assert f4["skeptic_verdict"] == "confirmed_cross_account"
        assert f4["human_review"]["status"] == "confirmed"
        assert f4["human_review"]["reviewer"] == "sec-lead"

        # Second retest: resolved -> appends V5; V4 history preserved
        v5 = po.record_retest_status(
            conn,
            PROJECT_A,
            42,
            status="resolved",
            retest_run_id="run_retest_2",
            note="403 returned across all methods",
            updated_by="qa-bot",
        )
        assert v5["version"] == 5
        assert v5["parent_version"] == 4
        assert v5["finding_reviews"]["42"]["retest"]["status"] == "resolved"
        assert po.get_outcome(conn, PROJECT_A, version=4)["finding_reviews"]["42"]["retest"]["status"] == "still_present"

        # Updating machine reproduction leaves human_review & retest untouched
        v6 = po.record_machine_reproduction(
            conn,
            PROJECT_A,
            42,
            reproduced=False,
            skeptic_verdict="no_longer_reproducible_post_fix",
        )
        assert v6["version"] == 6
        f6 = v6["finding_reviews"]["42"]
        assert f6["machine_reproduced"] is False
        assert f6["skeptic_verdict"] == "no_longer_reproducible_post_fix"
        assert f6["human_review"]["status"] == "confirmed"
        assert f6["retest"]["status"] == "resolved"


def test_validation_and_missing_outcome_errors(engine):
    with engine.begin() as conn:
        with pytest.raises(ResourceMissing):
            po.mark_evidence_viewed(conn, PROJECT_A, 1, viewer="alice")
        with pytest.raises(ResourceMissing):
            po.record_human_review(
                conn, PROJECT_A, 1, reviewer="alice", status="confirmed"
            )
        with pytest.raises(ResourceMissing):
            po.record_retest_status(conn, PROJECT_A, 1, status="resolved")

        po.create_outcome_snapshot(
            conn,
            PROJECT_A,
            run_status="completed",
            goal_outcome="achieved",
            summary={},
            finding_reviews=[{"finding_id": 5, "machine_reproduced": True}],
        )
        assert "5" in po.get_outcome(conn, PROJECT_A)["finding_reviews"]

        # Invalid retest statuses (including "not_retested" which is initial-only)
        for bad_status in ("not_retested", "fixed", "closed", ""):
            with pytest.raises(po.OutcomeValidationError):
                po.record_retest_status(conn, PROJECT_A, 5, status=bad_status)

        # Invalid human review status
        with pytest.raises(po.OutcomeValidationError):
            po.record_human_review(
                conn,
                PROJECT_A,
                5,
                reviewer="alice",
                status="approved",
                require_evidence_first=False,
            )

        # Invalid version query
        with pytest.raises(po.OutcomeValidationError):
            po.get_outcome(conn, PROJECT_A, version=0)


def test_finding_id_validated_against_security_findings_when_table_present():
    from datetime import UTC, datetime

    from sqlalchemy import insert

    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    for source in (t.security_findings, t.investigation_project_outcomes):
        columns = []
        for col in source.c:
            col_type = (
                Integer()
                if col.name in {"pk_id", "id"} and source.name == "security_findings"
                else Integer()
                if col.name == "pk_id"
                else col.type.as_generic()
            )
            if hasattr(col_type, "collation"):
                col_type.collation = None
            columns.append(
                Column(col.name, col_type, primary_key=col.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(eng)
    now = datetime.now(UTC)

    with eng.begin() as conn:
        conn.execute(
            insert(t.security_findings).values(
                id=10,
                project_id=PROJECT_A,
                finding_key="k10",
                title="Real Finding",
                threat_class="idor",
                severity="high",
                poe_level=3,
                verification_status="verified",
                cwe_ids_json=["CWE-639"],
                risk_summary="risk",
                report="report",
                created_at=now,
                updated_at=now,
            )
        )
        po.create_outcome_snapshot(
            conn,
            PROJECT_A,
            run_status="completed",
            goal_outcome="goal_met",
            summary={},
            finding_reviews={"10": {"machine_reproduced": True}},
        )
        # Valid finding_id succeeds
        v2 = po.mark_evidence_viewed(conn, PROJECT_A, 10, viewer="alice")
        assert v2["version"] == 2
        # Non-existent finding_id raises ResourceMissing instead of fabricating an entry
        with pytest.raises(ResourceMissing):
            po.mark_evidence_viewed(conn, PROJECT_A, 999, viewer="alice")
        with pytest.raises(ResourceMissing):
            po.record_human_review(
                conn,
                PROJECT_A,
                999,
                reviewer="alice",
                status="confirmed",
                require_evidence_first=False,
            )
        with pytest.raises(ResourceMissing):
            po.record_retest_status(conn, PROJECT_A, 999, status="resolved")
    eng.dispose()


def test_investigation_routes_typed_validation_ascii_checks_and_history_views():
    from contextlib import contextmanager
    from types import SimpleNamespace

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.dependencies import services
    from cyber_agent.api.errors import install_errors
    from cyber_agent.api.history import READ_VIEWS
    from cyber_agent.scenarios.investigation import routes as inv_routes

    # All 9 new read-only views must be present in HistoryMiddleware.READ_VIEWS
    expected_views = {
        "capabilities",
        "policy",
        "outcomes",
        "review-queue",
        "primitives",
        "hypotheses",
        "passive-signals",
        "harnesses",
        "oob-probes",
    }
    assert expected_views <= READ_VIEWS

    app = FastAPI()
    install_errors(app)
    app.include_router(inv_routes.router)

    @contextmanager
    def _dummy_conn():
        yield SimpleNamespace()

    @contextmanager
    def _dummy_mutation(_pid, capability=None):
        yield SimpleNamespace(), SimpleNamespace()

    app.dependency_overrides[services] = lambda: SimpleNamespace(
        database=SimpleNamespace(connection=_dummy_conn),
        projects=SimpleNamespace(mutation=_dummy_mutation),
    )

    pid = "proj_" + "a" * 32
    with TestClient(app) as client:
        # StrictInt rejects booleans & missing fields with 422 (never 500!)
        assert (
            client.post(
                f"/api/projects/{pid}/outcomes/evidence-viewed",
                json={"finding_id": True},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/projects/{pid}/outcomes/evidence-viewed",
                json={},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/projects/{pid}/outcomes/human-review",
                json={"finding_id": False, "status": "confirmed"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/projects/{pid}/outcomes/human-review",
                json={"finding_id": 1, "status": "invalid_status"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/projects/{pid}/outcomes/retest",
                json={"finding_id": "not-an-int", "status": "resolved"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/projects/{pid}/review-queue/rq_123/resolve",
                json={"status": "bad_status"},
            ).status_code
            == 422
        )
        assert (
            client.put(
                f"/api/projects/{pid}/capabilities",
                json={"unknown_flag": True},
            ).status_code
            == 422
        )
        assert (
            client.put(
                f"/api/projects/{pid}/policy",
                json={"in_scope_cidrs": ["not-a-cidr"]},
            ).status_code
            == 422
        )

        # Non-ASCII query/path parameters rejected with 422 before hitting MySQL ascii_bin!
        assert client.get(f"/api/projects/{pid}/review-queue?status=待复核").status_code == 422
        assert client.get(f"/api/projects/{pid}/primitives?kind=凭证").status_code == 422
        assert client.get(f"/api/projects/{pid}/hypotheses?goal_id=目标1").status_code == 422
        assert client.get(f"/api/projects/{pid}/passive-signals?asset_id=资产1").status_code == 422
        assert (
            client.post(
                f"/api/projects/{pid}/review-queue/中文项/resolve",
                json={"reviewer": "alice", "status": "reviewed"},
            ).status_code
            == 422
        )
