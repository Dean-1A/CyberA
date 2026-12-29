"""SubGoal scope revision: narrowing in place keeps the replaced text and why."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from cyber_agent.scenarios.investigation.fgs.context import (
    compact_card,
    subgoal_summary,
)
from cyber_agent.scenarios.investigation.fgs.graph import subgoal_revision
from cyber_agent.scenarios.investigation.fgs.tools import UpdateSubgoalArguments, specs
from tests.binding_support import binding_stub

AT = datetime(2026, 11, 9, tzinfo=UTC)
BROAD = {
    "description": "定位缺陷并取得官方回执",
    "success_criteria": "官方脆弱侧非零回执",
    "revisions_json": None,
}


def test_narrowing_description_records_previous_text_reason_and_run():
    changes = subgoal_revision(
        BROAD,
        description="确认 COM_Parse 对 com_token 的越界写位点与输入长度来源",
        reason="原范围等于 Goal；收窄到位点定位",
        run_id="run-decide-3",
        at=AT,
    )
    assert changes["description"].startswith("确认 COM_Parse")
    assert "success_criteria" not in changes
    assert changes["revisions_json"] == [
        {
            "at": AT.isoformat(),
            "run_id": "run-decide-3",
            "reason": "原范围等于 Goal；收窄到位点定位",
            "previous": {"description": "定位缺陷并取得官方回执"},
        }
    ]


def test_revisions_append_to_existing_history():
    current = {**BROAD, "revisions_json": [{"reason": "first", "previous": {}}]}
    changes = subgoal_revision(
        current,
        description="narrow",
        success_criteria="Fact 给出函数与行号",
        reason="second",
        at=AT,
    )
    assert [entry["reason"] for entry in changes["revisions_json"]] == [
        "first",
        "second",
    ]
    assert changes["revisions_json"][-1]["previous"] == {
        "description": "定位缺陷并取得官方回执",
        "success_criteria": "官方脆弱侧非零回执",
    }


def test_description_revision_rejects_blank_reason():
    with pytest.raises(ValidationError, match="revision_reason"):
        UpdateSubgoalArguments(
            subgoal_id="sg001", summary="s", description="narrow", revision_reason=" "
        )


def test_criteria_only_edit_keeps_working_without_reason():
    changes = subgoal_revision(BROAD, success_criteria="Fact 给出函数与行号", at=AT)
    assert changes["success_criteria"] == "Fact 给出函数与行号"
    assert changes["revisions_json"][0]["reason"] is None
    assert changes["revisions_json"][0]["previous"] == {
        "success_criteria": "官方脆弱侧非零回执"
    }


def test_unchanged_values_write_no_revision():
    assert (
        subgoal_revision(
            BROAD,
            description=BROAD["description"],
            success_criteria=BROAD["success_criteria"],
            reason="same",
            at=AT,
        )
        == {}
    )


def test_arguments_require_reason_for_description_but_parse_frozen_calls():
    with pytest.raises(ValidationError, match="revision_reason"):
        UpdateSubgoalArguments.model_validate(
            {"subgoal_id": "sg001", "summary": "s", "evidence_fact_ids": ["f001"],
             "description": "narrow"}
        )
    frozen = UpdateSubgoalArguments.model_validate(
        {"subgoal_id": "sg001", "summary": "s", "evidence_fact_ids": ["f001"],
         "success_criteria": "c"}
    )
    assert frozen.description is None and frozen.revision_reason is None
    # The server rejects an empty basis, so the schema states it up front.
    with pytest.raises(ValidationError, match="evidence_fact_ids"):
        UpdateSubgoalArguments.model_validate({"subgoal_id": "sg001", "summary": "s"})


def test_update_subgoal_schema_exposes_optional_revision_fields():
    tool = next(
        t for t in specs("decide", binding_stub()) if t["name"] == "update_subgoal"
    )
    properties = tool["input_schema"]["properties"]
    assert {"description", "revision_reason"} <= set(properties)
    assert not {"description", "revision_reason"} & set(
        tool["input_schema"].get("required", [])
    )


def test_cards_show_revision_count_and_latest_reason():
    sg = {
        "id": "sg001",
        "goal_id": "g001",
        "status": "open",
        "description": "narrow",
        "evidence_facts": [],
        "revisions": [
            {"reason": "too broad", "previous": {"description": "broad"}},
            {"reason": "clarify object", "previous": {"description": "less broad"}},
        ],
    }
    card = subgoal_summary(sg, [], [], expand=True)
    assert card["revisions"] == 2
    assert card["last_revision_reason"] == "clarify object"
    assert "broad" not in str(card["description"])
    assert compact_card(card)["revisions"] == 2
    assert "revisions" not in subgoal_summary({**sg, "revisions": None}, [], [])
