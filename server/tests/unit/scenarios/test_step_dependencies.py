"""Step depends_on is an execution DAG, not a second plan document."""

import pytest
from pydantic import ValidationError

from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.graph import (
    accept_dependencies,
    claimable_steps,
    idle_blocker,
)
from cyber_agent.scenarios.investigation.fgs.tools import AddStepsArguments, StepDraft


def step(
    step_id, *, goal="g001", concluded=None, execution=None, depends=None, priority=5
):
    return {
        "id": step_id,
        "goal_id": goal,
        "concluded_at": concluded,
        "claimed_run_id": None,
        "worker": None,
        "sub_goal_id": None,
        "priority": priority,
        "execution_json": execution or {},
        "depends_on_json": depends,
    }


def test_depends_on_stays_optional_for_frozen_runs():
    draft = StepDraft(from_facts=["origin"], description="map the entry")
    assert draft.depends_on == []
    schema = AddStepsArguments.model_json_schema()
    assert "depends_on" not in schema["$defs"]["StepDraft"]["required"]
    with pytest.raises(ValidationError):
        StepDraft(from_facts=["origin"], description="x", depends_on=["i001", "i001"])


def test_edges_must_already_exist_in_this_goal_and_not_be_abandoned():
    rows = {
        "i001": step("i001"),
        "i002": step("i002", goal="g002"),
        "i003": step("i003", concluded="done", execution={"abandoned": True}),
        "i004": step("i004", execution={"awaiting_replan": True}),
    }
    assert accept_dependencies(["i001", "i004"], "g001", rows) == ["i001", "i004"]
    assert accept_dependencies([], "g001", rows) is None
    with pytest.raises(repo.SolvingConflict, match="does not exist"):
        accept_dependencies(["i005"], "g001", rows)
    with pytest.raises(repo.SolvingConflict, match="active Goal"):
        accept_dependencies(["i002"], "g001", rows)
    with pytest.raises(repo.SolvingConflict, match="abandoned"):
        accept_dependencies(["i003"], "g001", rows)


def test_add_steps_writes_the_edge_once_from_steps_that_already_exist(monkeypatch):
    monkeypatch.setattr(repo, "require_solving", lambda *args, **kwargs: (None, None))
    monkeypatch.setattr(
        repo, "scope", lambda *args, **kwargs: (None, {"active_goal_id": "g001"})
    )
    monkeypatch.setattr(repo, "rows", lambda *args, **kwargs: [step("i001")])
    seen = {}

    def create(*args, **kwargs):
        seen["depends_on"] = kwargs["depends_on"]
        return {"id": "i009"}

    monkeypatch.setattr(repo, "create_intent", create)
    from cyber_agent.scenarios.investigation.fgs import graph

    graph.add_steps(
        None,
        "p",
        "decide",
        [
            {
                "from_facts": ["origin"],
                "description": "use the map",
                "depends_on": ["i001"],
            }
        ],
        created_by_run_id="run",
    )
    assert seen["depends_on"] == ["i001"]
    with pytest.raises(repo.SolvingConflict, match="does not exist"):
        graph.add_steps(
            None,
            "p",
            "decide",
            [
                {
                    "from_facts": ["origin"],
                    "description": "same batch",
                    "depends_on": ["i009"],
                }
            ],
            created_by_run_id="run",
        )


def test_resume_rejects_an_unsatisfied_dependency(monkeypatch):
    from cyber_agent.scenarios.investigation import budgeting

    earlier = step("i001")
    later = step(
        "i002",
        depends=["i001"],
        execution={"awaiting_replan": True, "last_execution_run_id": "run-1"},
    )
    later["plan_step_id"] = None
    monkeypatch.setattr(repo, "record", lambda conn, table, project, intent_id: later)
    monkeypatch.setattr(
        repo, "scope", lambda *args, **kwargs: (None, {"active_goal_id": "g001"})
    )
    monkeypatch.setattr(repo, "rows", lambda *args, **kwargs: [earlier, later])
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.budgeting.get_run",
        lambda conn, run_id: type("Run", (), {"context": {"goal_id": "g001"}})(),
    )
    with pytest.raises(repo.SolvingConflict, match="dependency Steps"):
        budgeting.validate_resume(None, "p", ["i002"])


def test_only_a_concluded_predecessor_unblocks_the_successor(monkeypatch):
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.fgs.graph.subgoal_rows",
        lambda *args, **kwargs: [],
    )
    earlier = step("i001", priority=9)
    later = step("i002", priority=1, depends=["i001"])
    claimable = claimable_steps(None, "p", "g001", intent_rows=[earlier, later])
    assert [item["id"] for item in claimable] == ["i001"]

    earlier["concluded_at"] = "done"
    claimable = claimable_steps(None, "p", "g001", intent_rows=[earlier, later])
    assert [item["id"] for item in claimable] == ["i002"]

    earlier["execution_json"] = {"abandoned": True}
    assert claimable_steps(None, "p", "g001", intent_rows=[earlier, later]) == []
    assert idle_blocker(later, {"i001": earlier, "i002": later}) is True
    later["claimed_run_id"] = "run"
    assert idle_blocker(later, {"i001": earlier, "i002": later}) is False
