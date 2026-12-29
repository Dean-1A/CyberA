import pytest

from cyber_agent.core.agent_runtime import AgentRuntimeSettings


def test_unknown_stage_budget_is_rejected():
    with pytest.raises(ValueError):
        AgentRuntimeSettings(
            scenarios={"dast": {"bootstrap": {"max_seconds": 1200, "max_turns": 100}}}
        )


@pytest.mark.parametrize("stage", ["reason", "explore", "conclude"])
@pytest.mark.parametrize(
    "limits",
    [{"max_seconds": None, "max_turns": None}, {"max_seconds": 37, "max_turns": 11}],
)
def test_stage_limits_roundtrip(stage, limits):
    settings = AgentRuntimeSettings(scenarios={"dast": {stage: limits}})
    restored = AgentRuntimeSettings.model_validate_json(settings.model_dump_json())
    assert restored.budget("dast", stage).model_dump() == limits


def test_project_timeout_defaults_to_none_and_roundtrips():
    assert AgentRuntimeSettings().project_timeout("dast") is None
    settings = AgentRuntimeSettings(scenarios={"dast": {"project_timeout_seconds": 28800}})
    restored = AgentRuntimeSettings.model_validate_json(settings.model_dump_json())
    assert restored.project_timeout("dast") == 28800


def test_project_timeout_rejects_below_one_minute():
    with pytest.raises(ValueError):
        AgentRuntimeSettings(scenarios={"dast": {"project_timeout_seconds": 30}})
