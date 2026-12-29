from __future__ import annotations

from types import SimpleNamespace

import pytest

from cyber_agent.core.runs.callbacks import ResultRejected
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.prompting import (
    load_prompt as load_stage_prompt,
)
from cyber_agent.scenarios.investigation.prompting import stage_templates
from cyber_agent.scenarios.investigation.results import RESULT_MODELS
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario
from tests.binding_support import binding_stub


def test_current_execution_results_do_not_accept_retired_phase_complete() -> None:
    assert "phase_complete" not in RESULT_MODELS
    assert {"finish_intent", "save_checkpoint", "finish_decide"} <= RESULT_MODELS.keys()


@pytest.mark.parametrize("name", ["phase_complete", "unknown_result"])
def test_unknown_execution_results_are_rejected_before_any_database_work(name) -> None:
    scenario = SimpleNamespace(binding=binding_stub(result_models=RESULT_MODELS))
    result = SimpleNamespace(tool_name=name, arguments={"summary": "old result"})
    run = SimpleNamespace(result=result, task_kind="execute")
    project = SimpleNamespace(id="project-test")
    with pytest.raises(ResultRejected, match="unsupported investigation result tool"):
        InvestigationScenario.validate_result(scenario, None, project, run, result)
    with pytest.raises(
        repo.SolvingConflict, match="unsupported investigation result tool"
    ):
        InvestigationScenario.accept_result(scenario, None, project, run)


def test_frozen_stage_templates_are_not_replaced_by_live_text_markers() -> None:
    stored = {"decide": "frozen decide", "execute": "frozen execute"}
    live = {
        "decide": "new instructions with depends_on and 人工登录会话",
        "execute": "new execution using 人工登录会话",
    }
    selected = stage_templates(stored, live)
    assert selected == stored
    selected["execute"] = "changed copy"
    assert stored["execute"] == "frozen execute"
    assert live["execute"] == "new execution using 人工登录会话"


@pytest.mark.parametrize("stored", [None, {}])
def test_projects_without_frozen_templates_use_the_current_stage_templates(
    stored,
) -> None:
    live = {"decide": "new decide", "execute": "new execute"}
    assert stage_templates(stored, live) == live


@pytest.mark.parametrize(
    "package",
    [
        "dast",
    ],
)
@pytest.mark.parametrize("kind", ["decide", "execute", "execute_conclude"])
def test_current_stages_use_the_fgs_context_instead_of_legacy_graph_placeholders(
    package, kind
) -> None:
    text = load_stage_prompt(
        f"{kind}.md", f"cyber_agent.scenarios.investigation.{package}"
    )
    assert "{graph_yaml}" in text
    assert "{subgoals}" not in text
    assert "{open_steps}" not in text
