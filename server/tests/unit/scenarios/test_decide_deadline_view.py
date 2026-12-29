import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import scenario as module
from cyber_agent.scenarios.investigation import scenario_prompts
from cyber_agent.scenarios.investigation.fgs import context, pages
from tests.binding_support import binding_stub


@pytest.mark.parametrize(
    "phase,elapsed,expected_remaining",
    [
        ("decide", 7200, None),
        ("decide", 10800, 3600),
        ("decide", 11400, 3000),
        ("decide", 18000, 0),
        ("execute", 11400, None),
        ("execute_conclude", 11400, None),
    ],
)
def test_runtime_prompt_handles_optional_deadline(
    monkeypatch, phase, elapsed, expected_remaining
):
    now = utc_now()
    monkeypatch.setattr(module, "utc_now", lambda: now)
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    monkeypatch.setattr(
        module.repo,
        "detail",
        Mock(return_value={
            "goals": [{"id": "g", "description": "Test goal"}],
            "intents": [],
            "facts": [],
        }),
    )
    monkeypatch.setattr(module.repo, "pending_triggers", Mock(return_value=[]))
    monkeypatch.setattr(context, "wake_view", Mock(return_value={}))
    monkeypatch.setattr(context, "products_slice", Mock(return_value={}))
    monkeypatch.setattr(pages, "prompt_context", Mock(return_value={}))
    monkeypatch.setattr(context, "encode", json.dumps)
    scenario = module.InvestigationScenario.__new__(module.InvestigationScenario)
    scenario.binding = binding_stub(prompts=lambda: {phase: "{runtime_context}"})
    scenario.project_type = "dast"
    scenario.config = SimpleNamespace(project_timeout_seconds=14400)
    project = SimpleNamespace(
        id="p", capabilities=[], created_at=now - timedelta(seconds=elapsed)
    )
    state = {
        "active_goal_id": "g",
        "origin_description": "Test origin",
        "reason_checkpoint_revision": 0,
        "prompts_json": {phase: "{runtime_context}"},
    }
    rendered = json.loads(scenario._prompt(None, project, state, phase, None))
    assert rendered["phase"] == phase
    assert "time_budget" not in rendered


def test_previous_decision_is_the_last_finished_decide_of_this_goal():
    def run(kind, status, goal="g", tool="finish_decide", summary="s"):
        return SimpleNamespace(
            task_kind=kind,
            status=status,
            context={"goal_id": goal},
            finished_at="t",
            result=SimpleNamespace(tool_name=tool, arguments={"summary": summary}),
        )

    runs = [
        run("decide", "succeeded", summary="older"),
        run("decide", "succeeded", summary="kept"),
        run("execute", "succeeded", tool="finish_intent"),
        run("decide", "failed", summary="failed"),
        run("decide", "succeeded", goal="other", summary="other goal"),
    ]
    assert scenario_prompts.previous_decision(runs, "g") == {
        "finished_at": "t",
        "summary": "kept",
    }
    assert scenario_prompts.previous_decision([], "g") is None
