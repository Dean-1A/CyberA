"""The /heat cache sees Decide-side writes that never advance frontier_revision."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import insert, update

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast import adapter
from cyber_agent.scenarios.investigation.fgs import graph
from cyber_agent.scenarios.investigation.fgs import heat as fgs_heat
from tests.unit.scenarios.test_dast_ledger import PROJECT_A as PID
from tests.unit.scenarios.test_dast_ledger import store as _store_fixture

store = _store_fixture


@pytest.fixture
def world(store, monkeypatch):
    """Real tables and fingerprint; the frontier never moves in this fixture."""
    state = {"active_goal_id": "g001", "frontier_revision": 1, "asset_revision": 1,
             "reason_checkpoint_revision": 0}
    monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (None, dict(state)))
    monkeypatch.setattr(repo, "pending_triggers", lambda *a, **kw: [])

    def detail(conn, pid):
        return {
            "project_id": pid,
            "subgoals": [repo.public_row(r) for r in repo.rows(conn, repo.subgoals, pid)],
            "facts": [repo.public_row(r) for r in repo.rows(conn, repo.facts, pid)],
            "intents": [repo.public_row(r) for r in repo.rows(conn, repo.intents, pid)],
        }

    monkeypatch.setattr(repo, "detail", detail)
    heat = Mock(side_effect=lambda detail, goal, wake_sources=(): detail)
    monkeypatch.setattr(fgs_heat, "heat_projection", heat)
    with store.begin() as conn:
        now = datetime.now(UTC)
        conn.execute(insert(t.investigation_goals).values(
            project_id=PID, id="g001", description="goal", status="active", seed_facts_json=[],
            proposed_by="user", created_at=now))
        conn.execute(insert(t.investigation_subgoals).values(
            project_id=PID, id="sg001", goal_id="g001", description="direction", summary="old",
            status="open", evidence_facts_json=[], created_at=now, updated_at=now))
        conn.execute(insert(t.investigation_facts).values(project_id=PID, id="f001", claim="c", created_at=now))
        yield SimpleNamespace(conn=conn, heat=heat, binding=adapter.DastBinding(None),
                              project=SimpleNamespace(id=PID))


def read(world):
    return world.binding.project_heat(world.conn, world.project)


def test_unchanged_sources_hit_the_cache(world):
    first = read(world)
    assert read(world) is first
    assert world.heat.call_count == 1


def test_update_subgoal_without_a_frontier_bump_is_visible(world):
    assert read(world)["subgoals"][0]["summary"] == "old"
    graph.update_subgoal(world.conn, PID, "sg001", "new summary", ["f001"], run_id="r1")
    assert read(world)["subgoals"][0]["summary"] == "new summary"
    assert world.heat.call_count == 2


@pytest.mark.parametrize("change", ["achieve", "abandon"])
def test_subgoal_status_changes_are_visible(world, change):
    read(world)
    world.conn.execute(update(t.investigation_subgoals).values(
        status="achieved" if change == "achieve" else "abandoned",
        updated_at=datetime.now(UTC) + timedelta(seconds=1)))
    assert read(world)["subgoals"][0]["status"] != "open"
    assert world.heat.call_count == 2


def test_withdrawing_a_fact_is_visible(world):
    read(world)
    world.conn.execute(update(t.investigation_facts).where(t.investigation_facts.c.id == "f001").values(
        withdrawn_at=datetime.now(UTC), withdrawn_reason="invalid"))
    assert read(world)["facts"][0]["withdrawn_at"] is not None
    assert world.heat.call_count == 2


def test_planning_a_new_step_is_visible(world):
    assert read(world)["intents"] == []
    world.conn.execute(insert(t.investigation_intents).values(
        project_id=PID, id="i001", description="new step", creator="decide", goal_id="g001",
        created_at=datetime.now(UTC)))
    assert [i["id"] for i in read(world)["intents"]] == ["i001"]
    assert world.heat.call_count == 2


def test_checkpoint_edits_of_a_step_are_visible(world):
    world.conn.execute(insert(t.investigation_intents).values(
        project_id=PID, id="i001", description="step", creator="decide", goal_id="g001",
        execution_json={"checkpoint": "a"}, created_at=datetime.now(UTC)))
    read(world)
    world.conn.execute(update(t.investigation_intents).values(
        execution_json={"checkpoint": "a longer checkpoint"}))
    read(world)
    assert world.heat.call_count == 2
