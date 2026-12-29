from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import RuntimeSpec

from cyber_agent.core.model_settings import SettingsView
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.scenarios.investigation import repository, scenario_drafting
from cyber_agent.scenarios.investigation import scenario as investigation
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario


def pin(project_id):
    """The runtime every project freezes at creation."""
    return RuntimeSpec(
        kind="docker", profile="dast-local", environment_key=f"cyber-agent/{project_id}"
    ).model_dump(mode="json")


@pytest.fixture(autouse=True)
def no_identities(monkeypatch):
    # Accounts live in project tables these drafts do not set up.
    monkeypatch.setattr(scenario_drafting.browser_policy, "identity_sessions", lambda *a: None)


@pytest.mark.parametrize("binding", [DastBinding()])
@pytest.mark.parametrize(
    "stage",
    ["decide", "execute", "execute_conclude"],
)
def test_investigation_runs_include_scene_rules_separate_from_stage(
    binding, stage, monkeypatch
):
    scenario = InvestigationScenario.__new__(InvestigationScenario)
    scenario.binding = binding
    scenario.project_type = binding.project_type
    scenario.config = DispatcherServerConfig(
        base_url="", token="", callback_token="", runtime_profile="dast-local"
    )
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "stage instructions")
    monkeypatch.setattr(repository, "counts", lambda *args: (1, 1, 0))
    monkeypatch.setattr(
        scenario_drafting, "stage_models", lambda *args, **kwargs: ["model-test"]
    )
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda *args: SettingsView())
    monkeypatch.setattr(investigation, "load_settings", lambda *args: SettingsView())
    draft = scenario.draft_run(
        Mock(),
        SimpleNamespace(id="proj_rules", preferred_worker=None, elapsed_execution_seconds=lambda now: 0, capabilities=()),
        {"active_goal_id": "g001", "workspace_url": None, "frontier_revision": 1,
         "runtime_spec_json": pin("proj_rules")},
        [],
        stage,
        None if stage == "decide" else {"id": "i001"},
    )
    assert draft.spec.prompt.text == "stage instructions"
    assert draft.spec.prompt.agents_md == binding.agent_instructions()
    assert "Fact" in draft.spec.prompt.agents_md
    assert {"get_graph", "get_node"} <= {tool.name for tool in draft.spec.live_tools}


@pytest.mark.parametrize("binding", [DastBinding()])
@pytest.mark.parametrize("project_limit", [1, 2, 4])
def test_investigation_intents_share_one_project_sandbox(
    monkeypatch, binding, project_limit
):
    scenario = InvestigationScenario.__new__(InvestigationScenario)
    scenario.binding = binding
    scenario.project_type = scenario.binding.project_type
    scenario.config = DispatcherServerConfig(
        base_url="", token="", callback_token="", runtime_profile="dast-local"
    )
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "stage instructions")
    monkeypatch.setattr(repository, "counts", lambda *args: (1, 1, 0))
    monkeypatch.setattr(
        scenario_drafting, "stage_models", lambda *args, **kwargs: ["model-test"]
    )
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda *args: SettingsView())
    monkeypatch.setattr(investigation, "load_settings", lambda *args: SettingsView())
    monkeypatch.setattr(scenario, "project_limit", lambda conn: project_limit)
    project = SimpleNamespace(id="proj_sandbox", preferred_worker=None, elapsed_execution_seconds=lambda now: 0, capabilities=())
    state = {
        "active_goal_id": "g001",
        "workspace_url": None,
        "frontier_revision": 1,
        "runtime_spec_json": pin(project.id),
    }
    first = scenario.draft_run(Mock(), project, state, [], "execute", {"id": "i001"})
    second = scenario.draft_run(Mock(), project, state, [], "execute", {"id": "i002"})
    decide = scenario.draft_run(Mock(), project, state, [], "decide", None)
    assert first.spec.runtime.environment_key == "cyber-agent/proj_sandbox"
    assert {
        first.spec.runtime.environment_key,
        second.spec.runtime.environment_key,
        decide.spec.runtime.environment_key,
    } == {"cyber-agent/proj_sandbox"}
    assert first.work_ref != second.work_ref
    parent = SimpleNamespace(
        run_id=decide.spec.run_id,
        task_kind="decide",
        status="succeeded",
        spec=decide.spec,
    )
    later_decide = scenario.draft_run(Mock(), project, state, [parent], "decide", None)
    next_goal = scenario.draft_run(
        Mock(), project, {**state, "active_goal_id": "g002"}, [], "decide", None
    )
    assert later_decide.spec.run_id != decide.spec.run_id
    assert (
        later_decide.spec.runtime.environment_key == first.spec.runtime.environment_key
    )
    assert next_goal.spec.runtime.environment_key == first.spec.runtime.environment_key
    other_project = scenario.draft_run(
        Mock(),
        SimpleNamespace(id="proj_other", preferred_worker=None, elapsed_execution_seconds=lambda now: 0, capabilities=()),
        {**state, "runtime_spec_json": pin("proj_other")},
        [],
        "decide",
        None,
    )
    assert (
        other_project.spec.runtime.environment_key != first.spec.runtime.environment_key
    )
    execution = SimpleNamespace(
        run_id=first.spec.run_id,
        task_kind="execute",
        status="yielded",
        spec=first.spec,
        worker_profile=first.spec.worker_profile,
        context={},
    )
    conclude = scenario.draft_run(
        Mock(),
        project,
        state,
        [execution],
        "execute_conclude",
        {"id": "i001"},
        resume=execution.run_id,
    )
    assert conclude.spec.runtime == first.spec.runtime
    assert conclude.spec.resume_session_from == execution.run_id


def failed_run(base):
    """A frozen failed Run with a Dispatcher fault code in its context."""
    return SimpleNamespace(
        run_id=base.spec.run_id,
        task_kind=base.spec.correlation.task_kind,
        status="failed",
        spec=base.spec,
        worker_profile=base.spec.worker_profile,
        context={
            "goal_id": "g001",
            "segment": 0,
            "model_stage": "explore",
            "dispatcher_error_code": "model_unknown",
            "has_session_history": True,
        },
        error_detail=(
            '{"kind":"unknown","source":"model_request","http_status":400,'
            '"upstream_code":"upstream_error",'
            '"message":"[code=upstream_error] The request could not be completed."}'
        ),
        created_at=None,
        environment_id="env1",
    )


@pytest.mark.parametrize("binding", [DastBinding()])
def test_stuck_slot_retry_keeps_session_and_switches_pool_model(
    monkeypatch, binding
):
    """A persistent slot failure rotates to the next pool model while keeping
    the session: resume_session_from points at the failed parent, only the
    model changes."""
    scenario = InvestigationScenario.__new__(InvestigationScenario)
    scenario.binding = binding
    scenario.project_type = binding.project_type
    scenario.config = DispatcherServerConfig(
        base_url="", token="", callback_token="", runtime_profile="dast-local"
    )
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "stage instructions")
    monkeypatch.setattr(repository, "counts", lambda *args: (1, 1, 0))
    monkeypatch.setattr(
        scenario_drafting, "stage_models", lambda *args, **kwargs: ["model-eco", "model-next"]
    )
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda *args: SettingsView())
    monkeypatch.setattr(investigation, "load_settings", lambda *args: SettingsView())
    project = SimpleNamespace(
        id="proj_stuck", preferred_worker=None, elapsed_execution_seconds=lambda now: 0,
        capabilities=(),
    )
    state = {
        "active_goal_id": "g001",
        "workspace_url": None,
        "frontier_revision": 1,
        "runtime_spec_json": pin(project.id),
    }
    first = scenario.draft_run(Mock(), project, state, [], "execute", {"id": "i001"})
    failed = failed_run(first)
    retry = scenario.draft_run(
        Mock(), project, state, [failed], "execute", {"id": "i001"}
    )
    assert retry is not None
    # Next pool model, not the failing one.
    assert retry.spec.llm_model_id == "model-next"
    # The session is kept: the retry resumes the failed parent.
    assert retry.spec.resume_session_from == first.spec.run_id
    # Model-switch resume preface instead of a fresh stage prompt.
    assert "模型额度变化切换模型" in retry.spec.prompt.text
    assert retry.context["model_switch"]["from_model"] == "model-eco"
    assert retry.context["model_switch"]["to_model"] == "model-next"
    assert retry.context["model_switch"]["reason"] == "quota_exhausted"
    assert retry.context["quota_models_tried"] == ["model-eco"]


@pytest.mark.parametrize("binding", [DastBinding()])
def test_stuck_slot_rotation_then_pool_exhaustion(monkeypatch, binding):
    """Rotating through the pool: second failure switches again; a slot that has
    spent its retries on every model goes back to Decide instead of failing the
    project."""
    scenario = InvestigationScenario.__new__(InvestigationScenario)
    scenario.binding = binding
    scenario.project_type = binding.project_type
    scenario.config = DispatcherServerConfig(
        base_url="", token="", callback_token="", runtime_profile="dast-local"
    )
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "stage instructions")
    monkeypatch.setattr(repository, "counts", lambda *args: (1, 1, 0))
    monkeypatch.setattr(
        scenario_drafting, "stage_models", lambda *args, **kwargs: ["model-a", "model-b", "model-c"]
    )
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda *args: SettingsView())
    monkeypatch.setattr(investigation, "load_settings", lambda *args: SettingsView())
    project = SimpleNamespace(
        id="proj_stuck", preferred_worker=None, elapsed_execution_seconds=lambda now: 0,
        capabilities=(),
    )
    state = {
        "active_goal_id": "g001",
        "workspace_url": None,
        "frontier_revision": 1,
        "runtime_spec_json": pin(project.id),
    }
    first = scenario.draft_run(Mock(), project, state, [], "execute", {"id": "i001"})
    second = scenario.draft_run(
        Mock(), project, state, [failed_run(first)], "execute", {"id": "i001"}
    )
    assert second.spec.llm_model_id == "model-b"
    second_failure = failed_run(second)
    second_failure.context["quota_models_tried"] = ["model-a"]
    third = scenario.draft_run(
        Mock(), project, state, [failed_run(first), second_failure], "execute", {"id": "i001"}
    )
    assert third.spec.llm_model_id == "model-c"
    assert third.spec.resume_session_from == second.spec.run_id

    from cyber_agent.core.projects.models import ProjectStatus

    def set_status(conn, project_id, status):
        project.status = status

    handed_back = []
    monkeypatch.setattr(investigation, "set_status", set_status, raising=True)
    monkeypatch.setattr(
        investigation.budgeting,
        "abandon_settlement",
        lambda conn, project_id, run, note, **kwargs: handed_back.append((run, kwargs)),
    )
    fourth = scenario.draft_run(
        Mock(), project, state,
        [failed_run(first), failed_run(second), failed_run(third)],
        "execute", {"id": "i001"},
    )
    assert fourth is None
    # A Step that spent its retries goes back to Decide with its session retired;
    # the Project keeps running.
    assert not hasattr(project, "status") or project.status is not ProjectStatus.FAILED
    assert len(handed_back) == 1
    assert handed_back[0][1] == {"outcome": "model_unavailable", "session_unusable": True}
