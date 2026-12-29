import pytest
from pydantic import ValidationError

from cyber_agent.core.model_settings import (
    Admission,
    ScenarioAdmission,
    SettingsChange,
    SettingsDocument,
    SettingsView,
)


def test_only_dast_limits_and_stages_are_accepted():
    stored = SettingsView(admission={"scenarios": {"dast": {"project_run_limit": 3}}})
    assert stored.admission.for_scenario("dast").project_run_limit == 3
    unknown = {"scenarios": {"future-scenario": {"project_run_limit": 2}}}
    with pytest.raises(ValidationError):
        SettingsView(admission=unknown)
    with pytest.raises(ValidationError):
        SettingsChange(expected_version=0, admission=unknown)
    with pytest.raises(ValidationError):
        SettingsChange(expected_version=0, stage_routes={"future-scenario": {"coordinator": ["m"]}})
    with pytest.raises(ValidationError):
        SettingsView(stage_routes={"dast": {"invalid-stage": ["model-a"]}})


def test_limits_and_independent_stages():
    settings = SettingsDocument(
        stage_routes={
            "dast": {
                "reason": "planner",
                "explore": "coder",
            }
        }
    )
    assert settings.admission.max_active_runs == "auto"
    assert settings.admission.max_running_projects == 5
    assert settings.stage_routes["dast"]["reason"] == ["planner"]


def test_model_pools_preserve_order_and_allow_clearing():
    value = SettingsDocument(
        stage_routes={"dast": {"reason": ["B", "A"], "explore": []}}
    )
    assert value.stage_routes["dast"] == {"reason": ["B", "A"], "explore": []}


@pytest.mark.parametrize(
    "pool", [["A", "A"], [""], [f"m{i}" for i in range(33)], [True]]
)
def test_invalid_model_pools(pool):
    with pytest.raises(ValidationError):
        SettingsDocument(stage_routes={"dast": {"explore": pool}})


@pytest.mark.parametrize("value", [-1, "unlimited", True])
def test_invalid_admission(value):
    with pytest.raises(ValidationError):
        Admission(max_active_runs=value)


@pytest.mark.parametrize(
    "field,value",
    [
        ("max_active_runs", -1),
        ("max_active_runs", True),
        ("max_running_projects", -1),
        ("project_run_limit", 0),
        ("project_run_limit", 65),
    ],
)
def test_invalid_scenario_admission(field, value):
    with pytest.raises(ValidationError):
        ScenarioAdmission(**{field: value})


def test_unknown_scenario_admission_rejected():
    with pytest.raises(ValidationError):
        Admission(scenarios={"unknown": {}})


def test_unknown_stage_and_secrets_are_rejected():
    with pytest.raises(ValidationError):
        SettingsChange(
            expected_version=0, stage_routes={"dast": {"root": "model"}}
        )
    with pytest.raises(ValidationError):
        SettingsChange(expected_version=0, api_key="not-server-configuration")


def test_approval_stage_only_where_dispatcher_classifies_and_at_most_eight(monkeypatch):
    from cyber_agent.core import model_settings
    from cyber_agent.core.model_settings import approval_models

    # A scenario whose Dispatcher does not classify approvals has no such stage.
    monkeypatch.setitem(
        model_settings.SCENARIO_STAGES,
        "unclassified",
        model_settings.SCENARIO_STAGES["dast"] - {"approval"},
    )
    SettingsDocument(stage_routes={"unclassified": {"reason": ["cls-a"]}})

    routes = {"dast": {"approval": ["cls-b", "cls-a"]}}
    assert SettingsDocument(stage_routes=routes).stage_routes == routes
    # Order is priority: the first routable model wins, no round robin.
    assert approval_models(SettingsView(stage_routes=routes), "dast") == [
        "cls-b",
        "cls-a",
    ]
    for invalid in (
        {"unclassified": {"approval": ["cls-a"]}},
        {"dast": {"approval": [f"m{i}" for i in range(9)]}},
    ):
        with pytest.raises(ValidationError):
            SettingsDocument(stage_routes=invalid)
