"""Priority ladder is a 1-10 selector shared by new writes and legacy 0-100 rows."""

import pytest
from pydantic import ValidationError

from cyber_agent.prompt_resources import tool_description
from cyber_agent.scenarios.investigation.fgs.graph import (
    claim_priority,
    claimable_steps,
)
from cyber_agent.scenarios.investigation.fgs.tools import StepDraft


def draft(priority):
    return StepDraft(from_facts=["origin"], description="verify", priority=priority)


@pytest.mark.parametrize("priority", [1, 3, 4, 6, 7, 10])
def test_ladder_accepts_the_ten_tiers(priority):
    assert draft(priority).priority == priority


@pytest.mark.parametrize("priority", [0, 11, -1, 100])
def test_out_of_ladder_values_are_rejected(priority):
    with pytest.raises(ValidationError):
        draft(priority)


def test_unspecified_priority_lands_on_the_support_band():
    assert draft(5).priority == 5


@pytest.mark.parametrize(
    ("legacy", "tier"),
    [(100, 10), (88, 9), (72, 7), (70, 7), (60, 6), (40, 4), (12, 1), (0, 1)],
)
def test_legacy_priorities_fold_onto_the_same_ladder(legacy, tier):
    assert claim_priority(legacy) == tier


def test_new_tiers_pass_through_unchanged():
    assert claim_priority(10) == 10
    assert claim_priority(1) == 1


def test_add_steps_text_states_which_end_of_the_ladder_is_claimed_first(monkeypatch):
    # A live run showed models reading "1" as most important under one model and
    # "9" under another, while the scheduler claims the larger number first.
    text = tool_description("add_steps")
    assert "数值越大越先领取" in text

    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.fgs.graph.subgoal_rows",
        lambda *args, **kwargs: [],
    )

    def step(intent_id, priority):
        return {
            "id": intent_id, "priority": priority, "concluded_at": None,
            "claimed_run_id": None, "worker": None, "goal_id": "g001",
            "sub_goal_id": None, "execution_json": None, "depends_on_json": None,
        }

    rows = [step("i001", 1), step("i002", 9), step("i003", 5)]
    claimable = claimable_steps(None, "p", "g001", intent_rows=rows)
    assert [item["id"] for item in claimable] == ["i002", "i003", "i001"]
