"""Unit tests for P3-G1: Fact correction dependency reverse-lookup & review queue."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    insert,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.core.errors import InvalidInput, ResourceMissing
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import correction_tracker as ct
from cyber_agent.scenarios.investigation import project_outcomes as po

PROJECT_A = "proj_correction_a"
PROJECT_B = "proj_correction_b"

TABLES = (
    t.investigation_finding_facts,
    t.investigation_subgoals,
    t.investigation_digest_versions,
    t.investigation_project_outcomes,
    t.investigation_review_queue,
)


@pytest.fixture
def engine():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    for source in TABLES:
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


def _seed_graph(conn):
    now = datetime.now(UTC)
    # Findings:
    # - Finding 101 cites f1 (affected)
    # - Finding 102 cites f10 (unaffected; prefix collision guard!)
    # - Finding 103 cites f2 (unaffected)
    # - Finding 999 in PROJECT_B cites f1 (other project; must be isolated!)
    conn.execute(
        insert(t.investigation_finding_facts),
        [
            {"project_id": PROJECT_A, "finding_id": 101, "fact_id": "f1"},
            {"project_id": PROJECT_A, "finding_id": 102, "fact_id": "f10"},
            {"project_id": PROJECT_A, "finding_id": 103, "fact_id": "f2"},
            {"project_id": PROJECT_B, "finding_id": 999, "fact_id": "f1"},
        ],
    )

    # SubGoals:
    # - sg1 has f1 in evidence_facts_json (affected)
    # - sg2 has f1 in summary_basis_json.fact_ids (affected)
    # - sg3 has f10 and f2 only (unaffected)
    # - sg_other in PROJECT_B has f1 (isolated)
    conn.execute(
        insert(t.investigation_subgoals),
        [
            {
                "id": "sg1",
                "project_id": PROJECT_A,
                "goal_id": "g1",
                "description": "Affected via evidence_facts_json",
                "status": "achieved",
                "evidence_facts_json": ["f1", "f2"],
                "summary_basis_json": {"fact_ids": ["f1"]},
                "created_at": now,
                "updated_at": now,
            },
            {
                "id": "sg2",
                "project_id": PROJECT_A,
                "goal_id": "g1",
                "description": "Affected via summary_basis_json",
                "status": "open",
                "evidence_facts_json": [],
                "summary_basis_json": {"fact_ids": ["f1"]},
                "created_at": now,
                "updated_at": now,
            },
            {
                "id": "sg3",
                "project_id": PROJECT_A,
                "goal_id": "g1",
                "description": "Unaffected subgoal with prefix-similar fact f10",
                "status": "open",
                "evidence_facts_json": ["f10", "f2"],
                "summary_basis_json": {"fact_ids": ["f10"]},
                "created_at": now,
                "updated_at": now,
            },
            {
                "id": "sg_other",
                "project_id": PROJECT_B,
                "goal_id": "g1",
                "description": "Other project subgoal",
                "status": "open",
                "evidence_facts_json": ["f1"],
                "summary_basis_json": None,
                "created_at": now,
                "updated_at": now,
            },
        ],
    )

    # Digest versions:
    # - dv_facts: source_manifest_json.facts contains {"id": "f1"} (affected)
    # - dv_edges: source_manifest_json.edges.from_facts contains "f1" (affected)
    # - dv_unaffected: references f10 and f2 only (unaffected)
    conn.execute(
        insert(t.investigation_digest_versions),
        [
            {
                "version_id": "a" * 64,
                "project_id": PROJECT_A,
                "goal_id": "g1",
                "branch_key": "step:i1",
                "schema_version": 1,
                "body_json": {"summary": "Branch 1"},
                "source_manifest_json": {
                    "facts": [{"id": "f1", "signature": "sig1"}],
                    "edges": {"from_facts": [], "produced": ["f1"]},
                },
                "created_at": now,
            },
            {
                "version_id": "b" * 64,
                "project_id": PROJECT_A,
                "goal_id": "g1",
                "branch_key": "step:i2",
                "schema_version": 1,
                "body_json": {"summary": "Branch 2"},
                "source_manifest_json": {
                    "facts": [{"id": "f2", "signature": "sig2"}],
                    "edges": {"from_facts": ["f1"], "produced": ["f2"]},
                },
                "created_at": now,
            },
            {
                "version_id": "c" * 64,
                "project_id": PROJECT_A,
                "goal_id": "g1",
                "branch_key": "step:i3",
                "schema_version": 1,
                "body_json": {"summary": "Unaffected branch"},
                "source_manifest_json": {
                    "facts": [{"id": "f10", "signature": "sig10"}],
                    "edges": {"from_facts": ["f10"], "produced": ["f20"]},
                },
                "created_at": now,
            },
        ],
    )

    # ProjectOutcomes:
    # - V1 references only Finding 102 (unaffected by f1)
    # - V2 references Finding 101 and Finding 102 (affected via Finding 101!)
    po.create_outcome_snapshot(
        conn,
        PROJECT_A,
        run_status="completed",
        goal_outcome="achieved",
        summary={"note": "v1"},
        finding_reviews={"102": {"machine_reproduced": True}},
        reason="initial_completion",
    )
    po.create_outcome_snapshot(
        conn,
        PROJECT_A,
        run_status="completed",
        goal_outcome="achieved",
        summary={"note": "v2"},
        finding_reviews={
            "101": {"machine_reproduced": True},
            "102": {"machine_reproduced": True},
        },
        reason="reopen_completion",
    )


def test_find_dependents_returns_exact_affected_set_and_excludes_unaffected(engine):
    with engine.begin() as conn:
        _seed_graph(conn)
        dependents = ct.find_dependents_of_fact(conn, PROJECT_A, "f1")

    assert dependents == {
        ("finding", "101"),
        ("subgoal", "sg1"),
        ("subgoal", "sg2"),
        ("digest_version", "a" * 64),
        ("digest_version", "b" * 64),
        ("project_outcome", "2"),
    }
    # Explicitly verify unaffected items and cross-project items are excluded
    assert ("finding", "102") not in dependents
    assert ("finding", "103") not in dependents
    assert ("finding", "999") not in dependents
    assert ("subgoal", "sg3") not in dependents
    assert ("subgoal", "sg_other") not in dependents
    assert ("digest_version", "c" * 64) not in dependents
    assert ("project_outcome", "1") not in dependents


def test_on_fact_changed_idempotent_dedup_key_and_no_duplicates(engine):
    with engine.begin() as conn:
        _seed_graph(conn)
        first = ct.on_fact_changed(
            conn,
            PROJECT_A,
            "f1",
            trigger_kind="fact_withdrawn",
            reason="Superseded by fresh negative control",
        )
        assert len(first) == 6

        # Verify deterministic SHA-256 dedup_key contract
        for item in first:
            expected_key = hashlib.sha256(
                f"{PROJECT_A}:{item['target_kind']}:{item['target_id']}:f1:fact_withdrawn".encode()
            ).hexdigest()
            assert item["dedup_key"] == expected_key
            assert item["status"] == "pending"
            assert item["trigger_fact_id"] == "f1"
            assert item["reason"] == "Superseded by fresh negative control"

        # Re-running the exact same correction must NOT duplicate rows
        second = ct.on_fact_changed(
            conn,
            PROJECT_A,
            "f1",
            trigger_kind="fact_withdrawn",
            reason="Retry after crash",
        )
        assert second == []
        queued = ct.list_review_queue(conn, PROJECT_A)
        assert len(queued) == 6

        # A distinct trigger_kind on the same fact creates distinct review entries
        corrected = ct.on_fact_changed(
            conn,
            PROJECT_A,
            "f1",
            trigger_kind="fact_corrected",
            reason="Fact claim edited",
        )
        assert len(corrected) == 6
        assert len(ct.list_review_queue(conn, PROJECT_A)) == 12
        # Other project remains untouched
        assert ct.list_review_queue(conn, PROJECT_B) == []


def test_on_fact_changed_rolls_back_atomically_with_caller_transaction(engine):
    with engine.begin() as conn:
        _seed_graph(conn)

    # Simulate a failing transaction after on_fact_changed runs
    with pytest.raises(RuntimeError, match="simulated crash"):
        with engine.begin() as conn:
            created = ct.on_fact_changed(
                conn,
                PROJECT_A,
                "f1",
                trigger_kind="fact_withdrawn",
                reason="Crash before commit",
            )
            assert len(created) == 6
            raise RuntimeError("simulated crash")

    # Zero partial/orphaned rows survive the rollback
    with engine.begin() as conn:
        assert ct.list_review_queue(conn, PROJECT_A) == []


def test_list_and_resolve_review_queue_items(engine):
    with engine.begin() as conn:
        _seed_graph(conn)
        created = ct.on_fact_changed(
            conn, PROJECT_A, "f1", trigger_kind="fact_withdrawn", reason="Withdrawn"
        )
        finding_item = next(i for i in created if i["target_kind"] == "finding")

        resolved = ct.resolve_review_item(
            conn,
            PROJECT_A,
            finding_item["id"],
            reviewer="alice",
            status="reviewed",
            resolution={"action": "reverified", "replacement_fact": "f99"},
        )
        assert resolved["status"] == "reviewed"
        assert resolved["reviewer"] == "alice"
        assert resolved["resolution"] == {
            "action": "reverified",
            "replacement_fact": "f99",
        }

        pending = ct.list_review_queue(conn, PROJECT_A, status="pending")
        reviewed = ct.list_review_queue(conn, PROJECT_A, status="reviewed")
        assert len(pending) == 5
        assert len(reviewed) == 1
        assert reviewed[0]["id"] == finding_item["id"]

        # Cross-project isolation on resolve
        with pytest.raises(ResourceMissing):
            ct.resolve_review_item(
                conn, PROJECT_B, finding_item["id"], reviewer="alice"
            )

        # Validation errors
        with pytest.raises(InvalidInput):
            ct.list_review_queue(conn, PROJECT_A, status="unknown_status")
        with pytest.raises(InvalidInput):
            ct.resolve_review_item(
                conn, PROJECT_A, finding_item["id"], reviewer="", status="reviewed"
            )
        with pytest.raises(InvalidInput):
            ct.resolve_review_item(
                conn, PROJECT_A, finding_item["id"], reviewer="alice", status="pending"
            )


def test_correction_tracker_parses_stringified_json_and_validates_ascii(engine):
    import json

    from cyber_agent.scenarios.investigation import capability_flags

    # capability_flags safely parses stringified JSON columns
    assert (
        capability_flags.resolve(json.dumps({"passive_ingestion": False}))[
            "passive_ingestion"
        ]
        is False
    )

    # correction_tracker JSON helpers parse stringified JSON safely
    assert ct._subgoal_references_fact(json.dumps(["f1", "f2"]), None, "f1") is True
    assert (
        ct._manifest_references_fact(
            json.dumps({"facts": [{"id": "f1"}]}), "f1"
        )
        is True
    )
    assert (
        ct._outcome_finding_ids(
            json.dumps({"42": {"machine_reproduced": True}}),
            json.dumps({"finding_ids": ["99"]}),
        )
        == {"42", "99"}
    )

    with engine.begin() as conn:
        with pytest.raises(InvalidInput):
            ct.find_dependents_of_fact(conn, PROJECT_A, "事实1")
        with pytest.raises(InvalidInput):
            ct.on_fact_changed(conn, PROJECT_A, "f1", trigger_kind="撤回")
        with pytest.raises(InvalidInput):
            ct.resolve_review_item(conn, PROJECT_A, "待办1", reviewer="alice")
