"""Current SubGoal outcomes stay available; retired execution names are rejected."""

from types import SimpleNamespace

import jsonschema
import pytest
from pydantic import ValidationError
from referencing import Registry

from cyber_agent.scenarios.investigation import live_tools
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast import adapter
from cyber_agent.scenarios.investigation.fgs import graph
from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE, EXECUTE
from cyber_agent.scenarios.investigation.fgs.tools import (
    CloseSubgoalArguments,
    execute,
    specs,
)
from tests.binding_support import binding_stub


def test_close_subgoal_outcome_requires_matching_payload():
    with pytest.raises(ValidationError, match="evidence_fact_ids"):
        CloseSubgoalArguments.model_validate(
            {"subgoal_id": "sg1", "outcome": "achieved"}
        )
    with pytest.raises(ValidationError, match="reason"):
        CloseSubgoalArguments.model_validate(
            {"subgoal_id": "sg1", "outcome": "abandoned"}
        )
    achieved = CloseSubgoalArguments.model_validate(
        {
            "subgoal_id": "sg1",
            "outcome": "achieved",
            "evidence_fact_ids": ["f1"],
        }
    )
    assert achieved.reason is None
    abandoned = CloseSubgoalArguments.model_validate(
        {"subgoal_id": "sg1", "outcome": "abandoned", "reason": "unsupported"}
    )
    assert abandoned.evidence_fact_ids == []


def test_close_subgoal_replaces_legacy_pair_in_decide_specs():
    binding = adapter.DastBinding(None)
    decide_names = {spec["name"] for spec in specs(DECIDE, binding)}
    assert "close_subgoal" in decide_names
    assert (
        not {"achieve_subgoal", "abandon_subgoal", "set_step_priority"} & decide_names
    )
    execute_names = {spec["name"] for spec in specs(EXECUTE, binding)}
    assert "close_subgoal" not in execute_names


@pytest.mark.parametrize(
    "name,arguments",
    [
        ("set_step_priority", {"intent_id": "i1", "priority": 3}),
        ("achieve_subgoal", {"subgoal_id": "sg1", "evidence_fact_ids": ["f1"]}),
        ("abandon_subgoal", {"subgoal_id": "sg1", "reason": "retired"}),
        ("unknown_tool", {}),
    ],
)
def test_retired_execution_names_are_rejected_without_reading_or_mutating_graph(
    monkeypatch, name, arguments
):
    def no_graph_access(*args, **kwargs):
        pytest.fail("unknown tools must not access the graph or look up an Intent")

    for method in ("achieve_subgoal", "abandon_subgoal"):
        monkeypatch.setattr(graph, method, no_graph_access)
    monkeypatch.setattr(repo, "record", no_graph_access)
    with pytest.raises(repo.SolvingConflict, match="unknown live tool"):
        live_tools.execute(
            None,
            SimpleNamespace(id="project-test"),
            SimpleNamespace(task_kind=DECIDE, context={"goal_id": "g1"}),
            SimpleNamespace(tool_name=name, arguments=arguments),
            SimpleNamespace(binding=binding_stub()),
        )


@pytest.mark.parametrize("outcome", ["achieved", "abandoned"])
def test_close_subgoal_keeps_both_current_outcomes(monkeypatch, outcome):
    calls = []

    def close(*args, **kwargs):
        calls.append((args, kwargs))
        return {"id": "sg1", "status": outcome}

    method = "achieve_subgoal" if outcome == "achieved" else "abandon_subgoal"
    monkeypatch.setattr(graph, method, close)
    arguments = {"subgoal_id": "sg1", "outcome": outcome, "summary": "done"}
    if outcome == "achieved":
        arguments["evidence_fact_ids"] = ["f1"]
    else:
        arguments["reason"] = "no new evidence"
    result = execute(
        None,
        SimpleNamespace(id="project-test"),
        SimpleNamespace(task_kind=DECIDE, context={"goal_id": "g1"}),
        SimpleNamespace(tool_name="close_subgoal", arguments=arguments),
        None,
    )
    assert result == {"subgoal": {"id": "sg1", "status": outcome}, "outcome": outcome}
    assert calls == [
        (
            (
                None,
                "project-test",
                "sg1",
                ["f1"] if outcome == "achieved" else "no new evidence",
            ),
            {"summary": "done", "run_id": None}
            if outcome == "achieved"
            else {"summary": "done", "evidence_fact_ids": [], "run_id": None},
        )
    ]


def test_close_subgoal_schema_is_valid_jsonschema():
    schema = next(
        spec["input_schema"]
        for spec in specs(DECIDE, adapter.DastBinding(None))
        if spec["name"] == "close_subgoal"
    )
    jsonschema.Draft202012Validator(schema, registry=Registry())
    assert schema["properties"]["outcome"]["enum"] == ["achieved", "abandoned"]


@pytest.mark.parametrize("evidence", [None, [], ["f1"]])
def test_abandon_subgoal_accepts_optional_evidence(monkeypatch, evidence):
    from unittest.mock import Mock

    conn = Mock()
    monkeypatch.setattr(repo, "detail", Mock(return_value={"facts": [{"id": "f1", "claim": "observed"}]}))
    monkeypatch.setattr(graph, "require_open_subgoal", Mock())
    monkeypatch.setattr(graph, "require_settled_subgoal", Mock())
    monkeypatch.setattr(graph, "subgoal_record", Mock(return_value={"id": "sg1", "status": "abandoned"}))
    validate = Mock()
    monkeypatch.setattr(repo, "validate_sources", validate)
    result = graph.abandon_subgoal(conn, "p", "sg1", "no useful experiment", evidence_fact_ids=evidence)
    assert result["status"] == "abandoned"
    params = conn.execute.call_args.args[0].compile().params
    assert params["reason"] == "no useful experiment"
    if evidence:
        validate.assert_called_once_with(conn, "p", evidence)
        assert params["evidence_facts_json"] == evidence
    else:
        validate.assert_not_called()
        assert "evidence_facts_json" not in params
