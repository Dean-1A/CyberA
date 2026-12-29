"""A Step corrects the Facts it saved itself; other Steps' Facts stay Decide's."""

import pytest

from cyber_agent.scenarios.investigation import live_tools
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs import tools as fgs_tools
from cyber_agent.scenarios.investigation.models import FactInput

# i154 saved f354; f110 belongs to another Step.
EDGES = [
    {"intent_id": "i154", "fact_id": "f354", "edge_role": "product"},
    {"intent_id": "i154", "fact_id": "f110", "edge_role": "source"},
    {"intent_id": "i039", "fact_id": "f110", "edge_role": "product"},
]
FACT = FactInput(claim="更正 f354 的计数：10 条返回真实数据", evidence="GET 明细")


@pytest.fixture
def board(monkeypatch):
    calls = {"recorded": [], "withdrawn": []}
    monkeypatch.setattr(repo, "rows", lambda conn, table, project_id: EDGES)

    def record(conn, project_id, intent_id, fact):
        calls["recorded"].append(fact)
        return {"id": calls.get("new_id", "f358"), "claim": fact.claim}

    def withdraw(conn, project_id, fact_ids, reason):
        if "error" in calls:
            raise repo.SolvingConflict(calls["error"])
        calls["withdrawn"].append((fact_ids, reason))
        return [{"id": fact_id} for fact_id in fact_ids]

    monkeypatch.setattr(live_tools, "record_fact", record)
    monkeypatch.setattr(repo, "withdraw_facts", withdraw)
    return calls


def test_the_correction_withdraws_the_steps_own_fact(board):
    result = live_tools.record_correction(None, "p", "i154", FACT, ["f354"])
    assert result == {
        "fact": {"id": "f358", "claim": FACT.claim},
        "withdrawn": [{"id": "f354"}],
    }
    assert board["withdrawn"] == [(["f354"], "由 f358 更正")]


def test_another_steps_fact_is_refused_before_anything_is_saved(board):
    with pytest.raises(repo.SolvingConflict) as raised:
        live_tools.record_correction(None, "p", "i154", FACT, ["f354", "f110"])
    message = str(raised.value)
    assert message.startswith("nothing was recorded")
    assert "not f110" in message and "Decide judges" in message
    assert board["recorded"] == [] and board["withdrawn"] == []


def test_a_word_for_word_repeat_is_not_a_correction(board):
    board["new_id"] = "f354"  # record_fact returned the existing identical Fact
    with pytest.raises(repo.SolvingConflict, match="repeats f354 word for word"):
        live_tools.record_correction(None, "p", "i154", FACT, ["f354"])
    assert board["withdrawn"] == []


def test_a_blocked_withdrawal_points_back_to_a_plain_record(board):
    board["error"] = "close or abandon the open Steps that still cite these Facts"
    with pytest.raises(repo.SolvingConflict) as raised:
        live_tools.record_correction(None, "p", "i154", FACT, ["f354"])
    message = str(raised.value)
    assert message.startswith("nothing was recorded: close or abandon")
    assert "without corrects" in message


@pytest.mark.parametrize("binding", [DastBinding()])
def test_only_record_fact_offers_corrects(binding):
    specs = {s["name"]: s["input_schema"] for s in fgs_tools.specs("execute", binding)}
    corrects = specs["record_fact"]["properties"]["corrects"]
    assert corrects["type"] == "array" and corrects["maxItems"] == 32
    assert "本 Step 自己保存" in corrects["description"]
    assert "corrects" not in specs["record_fact"].get("required", [])
    assert all(
        "corrects" not in schema.get("properties", {})
        for name, schema in specs.items()
        if name != "record_fact"
    )
