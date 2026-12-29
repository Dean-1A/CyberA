"""Tests for Explicit Hypothesis Tree for Decide (P3-C2)."""

from __future__ import annotations

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, update

from cyber_agent.core.errors import InvalidInput, ResourceMissing, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import hypotheses as hyp
from cyber_agent.scenarios.investigation.fgs.context import (
    decide_context_extras,
    hypotheses_summary,
    products_slice,
    repeated_directions,
)

PID = "proj_" + "b" * 32


@pytest.fixture
def engine(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'hypotheses.db'}")
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_hypotheses,
        t.investigation_primitives,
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


def test_hypothesis_crud_parent_child_disproofs_and_confidence_evolution(engine):
    with engine.begin() as conn:
        root = hyp.create_hypothesis(
            conn,
            PID,
            "g001",
            title="Admin API lacks authorization checks",
            statement="Account B may access /api/admin/users directly without admin role.",
            asset_ids=["asset-admin-users"],
            primitive_ids=["p001"],
            preconditions=["Account B session published"],
            confidence=60,
        )
        assert root["id"] == "hyp001"
        assert root["status"] == "open"
        assert root["confidence"] == 60
        assert root["parent_hypothesis_id"] is None

        child_a = hyp.create_hypothesis(
            conn,
            PID,
            "g001",
            title="Direct GET /api/admin/users with Account B",
            statement="Direct GET returns full user list under Account B cookie.",
            parent_hypothesis_id=root["id"],
            asset_ids=["asset-admin-users"],
            confidence=55,
        )
        child_b = hyp.create_hypothesis(
            conn,
            PID,
            "g001",
            title="X-Original-URL header bypass to /api/admin/users",
            statement="Reverse proxy honors X-Original-URL rewrite to bypass auth middleware.",
            parent_hypothesis_id=root["id"],
            asset_ids=["asset-admin-users"],
            confidence=45,
        )
        assert [child_a["id"], child_b["id"]] == ["hyp002", "hyp003"]
        assert child_a["parent_hypothesis_id"] == "hyp001"

        # Transition child_a to testing, link step, record disproof, then refute with lowered confidence
        testing = hyp.update_hypothesis(
            conn,
            PID,
            child_a["id"],
            status="testing",
            link_step_id="i010",
            add_primitive_ids=["p002"],
        )
        assert testing["status"] == "testing"
        assert testing["linked_step_ids"] == ["i010"]
        assert testing["primitive_ids"] == ["p002"]

        refuted = hyp.update_hypothesis(
            conn,
            PID,
            child_a["id"],
            status="refuted",
            confidence=5,
            add_disproof={
                "method": "GET /api/admin/users with Account B Bearer secret_token_12345678",
                "result": "HTTP 403 Forbidden with RBAC middleware header",
                "fact_id": "f010",
            },
        )
        assert refuted["status"] == "refuted"
        assert refuted["confidence"] == 5
        assert len(refuted["disproofs"]) == 1
        assert refuted["disproofs"][0]["fact_id"] == "f010"
        # Raw bearer token inside disproof method is redacted
        assert "secret_token_12345678" not in refuted["disproofs"][0]["method"]
        assert "<redacted:" in refuted["disproofs"][0]["method"]

        # Duplicate disproof is deduplicated
        refuted_again = hyp.update_hypothesis(
            conn,
            PID,
            child_a["id"],
            add_disproof={
                "method": "GET /api/admin/users with Account B Bearer secret_token_12345678",
                "result": "HTTP 403 Forbidden with RBAC middleware header",
                "fact_id": "f010",
            },
        )
        assert len(refuted_again["disproofs"]) == 1

        # Confirm child_b with high confidence
        confirmed = hyp.update_hypothesis(
            conn,
            PID,
            child_b["id"],
            status="confirmed",
            confidence=95,
            link_step_id="i011",
        )
        assert confirmed["status"] == "confirmed"
        assert confirmed["confidence"] == 95

        # Filtering include_closed=False returns only open/testing
        open_only = hyp.list_hypotheses(conn, PID, "g001", include_closed=False)
        assert [h["id"] for h in open_only] == ["hyp001"]
        all_hyps = hyp.list_hypotheses(conn, PID, "g001", include_closed=True)
        assert [h["id"] for h in all_hyps] == ["hyp001", "hyp002", "hyp003"]

        # Tree view builds nested parent-child structure + open/refuted/confirmed summaries
        tree = hyp.hypothesis_tree_view(conn, PID, "g001")
        assert tree["counts"] == {
            "total": 3,
            "open": 1,
            "testing": 0,
            "confirmed": 1,
            "refuted": 1,
            "parked": 0,
        }
        assert len(tree["roots"]) == 1
        assert tree["roots"][0]["id"] == "hyp001"
        assert [c["id"] for c in tree["roots"][0]["children"]] == ["hyp002", "hyp003"]
        assert [h["id"] for h in tree["open_summary"]] == ["hyp001"]
        assert [h["id"] for h in tree["refuted_summary"]] == ["hyp002"]
        assert tree["refuted_summary"][0]["disproofs"][0]["fact_id"] == "f010"
        assert [h["id"] for h in tree["confirmed_summary"]] == ["hyp003"]


def test_hypothesis_validation_and_goal_boundaries(engine):
    with engine.begin() as conn:
        g1_hyp = hyp.create_hypothesis(
            conn,
            PID,
            "g001",
            title="Goal 1 root",
            statement="Root hypothesis in goal 1",
        )
        with pytest.raises(ResourceMissing):
            hyp.create_hypothesis(
                conn,
                PID,
                "g001",
                title="Orphan",
                statement="Missing parent",
                parent_hypothesis_id="hyp999",
            )
        with pytest.raises(StateConflict):
            hyp.create_hypothesis(
                conn,
                PID,
                "g002",
                title="Cross-goal child",
                statement="Parent belongs to g001",
                parent_hypothesis_id=g1_hyp["id"],
            )
        with pytest.raises(InvalidInput):
            hyp.create_hypothesis(
                conn, PID, "g001", title="Bad conf", statement="x", confidence=150
            )
        with pytest.raises(InvalidInput):
            hyp.update_hypothesis(conn, PID, g1_hyp["id"], status="unknown")
        with pytest.raises(ResourceMissing):
            hyp.update_hypothesis(conn, PID, "hyp999", status="parked")


def test_decide_context_prefers_hypothesis_tree_over_repeated_directions(engine):
    # Legacy detail with 3 closed steps sharing the same title pattern and NO hypotheses
    repeated_steps = [
        {
            "id": f"i00{n}",
            "goal_id": "g001",
            "title": f"Test IDOR on order {n}",
            "description": f"Test IDOR on order {n}",
            "concluded_at": "done",
            "from_facts": [],
            "produced": [],
            "execution": {"outcome": "completed"},
        }
        for n in range(1, 4)
    ]
    legacy_detail = {
        "goals": [{"id": "g001", "status": "active", "description": "idor"}],
        "subgoals": [],
        "intents": repeated_steps,
        "facts": [],
        "hints": [],
    }
    # Legacy projects without hypotheses keep repeated_directions working unchanged
    assert len(repeated_directions(repeated_steps, set())) == 1
    legacy_extras = decide_context_extras(legacy_detail, "g001")
    assert "repeated_directions" in legacy_extras
    assert "hypotheses" not in legacy_extras

    # When hypothesis_tree is active with explicit hypotheses, Decide prefers hypotheses over title folding
    with engine.begin() as conn:
        h1 = hyp.create_hypothesis(
            conn,
            PID,
            "g001",
            title="Order IDOR via numeric ID substitution",
            statement="Replacing order_id returns another user's order.",
            confidence=70,
        )
        hyp.update_hypothesis(
            conn,
            PID,
            h1["id"],
            status="refuted",
            confidence=10,
            link_step_id="i001",
            add_disproof={
                "method": "Replayed order 1001..1003 as Account B",
                "result": "403 Forbidden on all three",
                "fact_id": "f001",
            },
        )
        hyps = hyp.list_hypotheses(conn, PID, "g001")
        # products_slice exposes hypotheses when capability is active
        sliced = products_slice(conn, PID, "g001", ("hypothesis_tree",))
        assert sliced is not None
        assert sliced["hypotheses"]["counts"]["refuted"] == 1

        # Disabling hypothesis_tree flag rolls back products_slice cleanly
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == PID)
            .values(capability_flags_json={"hypothesis_tree": False})
        )
        rolled_back = products_slice(conn, PID, "g001", ("hypothesis_tree",))
        assert rolled_back is None

    assert (
        repeated_directions(
            repeated_steps, set(), hypotheses=hyps, hypothesis_tree_active=True
        )
        == []
    )
    active_detail = {**legacy_detail, "hypotheses": hyps}
    active_extras = decide_context_extras(
        active_detail,
        "g001",
        capabilities=("hypothesis_tree",),
        capability_flags={"hypothesis_tree": True},
    )
    assert "hypotheses" in active_extras
    assert "repeated_directions" not in active_extras
    assert active_extras["hypotheses"]["counts"]["refuted"] == 1
    assert hypotheses_summary(hyps, goal_id="g001")["refuted_summary"][0]["id"] == "hyp001"

    # Rollback via capability_flags falls back to repeated_directions
    rollback_extras = decide_context_extras(
        active_detail,
        "g001",
        capabilities=("hypothesis_tree",),
        capability_flags={"hypothesis_tree": False},
    )
    assert "hypotheses" not in rollback_extras
    assert "repeated_directions" in rollback_extras


def test_hypothesis_live_tools_upsert_list_and_rollback(engine):
    assert {spec["name"] for spec in hyp.HYPOTHESIS_TOOL_SPECS} == {
        "upsert_hypothesis",
        "list_hypotheses",
    }
    with engine.begin() as conn:
        created = hyp.handle_hypothesis_tool(
            conn,
            PID,
            "g001",
            "upsert_hypothesis",
            {
                "title": "SSRF reaches internal metadata",
                "statement": "Fetching 169.254.169.254 returns IAM role credentials.",
                "primitive_ids": ["p001"],
                "confidence": 65,
            },
        )
        assert created["created"] is True
        hid = created["hypothesis"]["id"]
        assert hid == "hyp001"

        updated = hyp.handle_hypothesis_tool(
            conn,
            PID,
            "g001",
            "upsert_hypothesis",
            {
                "hypothesis_id": hid,
                "status": "testing",
                "confidence": 75,
                "link_step_id": "i020",
                "primitive_ids": ["p002"],
            },
        )
        assert updated["created"] is False
        assert updated["hypothesis"]["status"] == "testing"
        assert updated["hypothesis"]["confidence"] == 75
        assert updated["hypothesis"]["primitive_ids"] == ["p001", "p002"]

        tree_res = hyp.handle_hypothesis_tool(
            conn, PID, "g001", "list_hypotheses", {"view": "tree"}
        )
        assert tree_res["counts"]["testing"] == 1

        list_res = hyp.handle_hypothesis_tool(
            conn, PID, "g001", "list_hypotheses", {"view": "list", "include_closed": False}
        )
        assert list_res["total"] == 1

        # Missing required title on create raises InvalidInput
        with pytest.raises(InvalidInput):
            hyp.handle_hypothesis_tool(
                conn, PID, "g001", "upsert_hypothesis", {"statement": "missing title"}
            )

        # Disabled feature flag rejects tool calls with StateConflict
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == PID)
            .values(capability_flags_json={"hypothesis_tree": False})
        )
        with pytest.raises(StateConflict):
            hyp.handle_hypothesis_tool(conn, PID, "g001", "list_hypotheses", {})


def test_hypotheses_ascii_validation_and_missing_schema_helper(engine):
    from sqlalchemy.exc import OperationalError, ProgrammingError

    with engine.begin() as conn:
        with pytest.raises(InvalidInput):
            hyp.create_hypothesis(
                conn, PID, "目标001", title="Test", statement="Statement"
            )
        with pytest.raises(InvalidInput):
            hyp.create_hypothesis(
                conn,
                PID,
                "g001",
                title="Test",
                statement="Statement",
                parent_hypothesis_id="假设001",
            )
        with pytest.raises(InvalidInput):
            hyp.update_hypothesis(conn, PID, "假设001", status="parked")
        with pytest.raises(InvalidInput):
            hyp.list_hypotheses(conn, PID, goal_id="目标001")

    class _FakeOrig(Exception):
        def __init__(self, code, msg):
            self.args = (code, msg)

    assert hyp._is_missing_schema_error(
        ProgrammingError("SELECT 1", {}, _FakeOrig(1146, "Table doesn't exist"))
    )
    assert not hyp._is_missing_schema_error(
        OperationalError("SELECT 1", {}, _FakeOrig(2013, "Lost connection"))
    )
