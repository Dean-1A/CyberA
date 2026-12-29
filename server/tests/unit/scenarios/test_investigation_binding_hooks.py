"""Shared Investigation products coexist with binding-specific runtime hooks."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from cyber_agent.core.model_settings import SettingsView
from cyber_agent.core.projects.models import (
    CAPABILITIES,
    Project,
    ProjectCapabilityUnavailable,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import findings, live_tools, scenario_drafting
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation.assets import service as asset_service
from cyber_agent.scenarios.investigation.assets import tools as asset_tools
from cyber_agent.scenarios.investigation.dast.adapter import (
    PACKAGE as DAST_PROMPT_PACKAGE,
)
from cyber_agent.scenarios.investigation.fgs import results as fgs_results
from cyber_agent.scenarios.investigation.fgs import scheduler
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
)
from cyber_agent.scenarios.investigation.findings import ReportFinding
from tests.binding_support import binding_stub


@pytest.mark.parametrize("kind", [DECIDE, EXECUTE, EXECUTE_CONCLUDE])
def test_scenario_phase_tools_are_filtered_before_exposure(kind):
    binding = binding_stub()
    names = {tool["name"] for tool in live_tools.tool_specs(kind, binding)}
    final = {tool["name"] for tool in fgs_results.tool_specs(kind, binding.result_models)}
    assert {"get_graph", "get_node"} <= names
    assert "get_asset_context" not in names
    # The default binding declares no products: no asset or Finding tools.
    assert not names & {tool["name"] for tool in asset_tools.specs(kind, report_model=ReportFinding)}
    assert not names & final
    if kind == DECIDE:
        assert {"add_steps", "propose_completion", "steer_work", "stop_work"} <= names
        assert not names & {"record_fact", "report_progress", "record_observations", "report_finding"}
        assert final == {"finish_decide"}
    else:
        assert {"record_fact", "report_progress"} <= names
        assert "record_observations" not in names
        assert "report_finding" not in names
        assert not names & {"add_steps", "propose_completion", "steer_work", "stop_work"}
        assert final == ({"finish_intent", "save_checkpoint"} | (
            {"conclude_intent"} if kind == EXECUTE_CONCLUDE else set()
        ))


def test_benchmark_extension_can_override_a_schema():
    binding = binding_stub()
    replacement = {
        "name": "record_fact",
        "description": "Record a benchmark-specific claim.",
        "input_schema": {"type": "object", "properties": {}},
    }
    binding.live_tool_specs = Mock(return_value=[replacement])
    specs = live_tools.tool_specs(EXECUTE, binding)
    by_name = {spec["name"]: spec for spec in specs}
    assert by_name["record_fact"] == replacement
    assert len(by_name) == len(specs)


def productless_project(monkeypatch):
    # Every scene now declares asset products; strip them to keep the gate covered.
    monkeypatch.setitem(CAPABILITIES, ProjectType.DAST, tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c not in {"asset_inventory", "asset_intel"}
    ))
    return Project(
        id="proj_" + "a" * 32,
        project_type=ProjectType.DAST,
        title="Static audit",
        status=ProjectStatus.ACTIVE,
        created_at=utc_now(),
        updated_at=utc_now(),
    )


@pytest.mark.parametrize(
    "name", ["record_observations", "get_asset_context"]
)
def test_productless_scenario_rejects_product_tool_before_database_access(name, monkeypatch):
    # report_finding 的能力校验在 findings.record 内部，由
    # test_findings_record_capability_gate 单独覆盖。
    invocation = SimpleNamespace(tool_name=name, arguments={})
    project = productless_project(monkeypatch)
    with pytest.raises(ProjectCapabilityUnavailable, match="asset_inventory"):
        asset_tools.execute(None, project, None, invocation, binding_stub(project_type=ProjectType.DAST))


@pytest.mark.parametrize("save, capability", [
    (asset_service.record_observations, "asset_inventory"),
])
def test_productless_scenario_cannot_bypass_product_service(save, capability, monkeypatch):
    project = productless_project(monkeypatch)
    with pytest.raises(ProjectCapabilityUnavailable, match=capability):
        save(None, project, None, 1, {})


@pytest.mark.parametrize("has_findings", [True, False])
def test_findings_record_capability_gate(monkeypatch, has_findings):
    # findings 交付只要求 findings 能力：未声明 findings 能力的场景被拒；
    # 声明了 findings 的场景通过能力关后在参数校验处失败（{} 不是合法报告）。
    project_type = ProjectType.DAST
    if not has_findings:
        monkeypatch.setitem(CAPABILITIES, project_type, tuple(
            c for c in CAPABILITIES[project_type] if c != "findings"
        ))
    expected = ValidationError if has_findings else ProjectCapabilityUnavailable
    with pytest.raises(expected):
        findings.record(
            None, productless_project(monkeypatch), None, 1, {},
            binding=binding_stub(project_type=project_type),
        )


def test_binding_adds_tools_and_replaces_fact_schema_without_duplicates():
    original = binding_stub()
    replacement = {
        "name": "record_fact",
        "description": "Save a source-grounded vulnerability claim.",
        "input_schema": {
            "type": "object",
            "properties": {"claim": {"type": "string"}},
            "required": ["claim"],
            "additionalProperties": False,
        },
    }
    additional = {
        "name": "query_application_graph",
        "description": "Read the application graph.",
        "input_schema": {"type": "object", "properties": {}},
    }
    binding = binding_stub(
        live_tool_specs=Mock(return_value=[replacement, additional]),
    )
    before = live_tools.fgs_tools.specs(EXECUTE, original)
    after = live_tools.tool_specs(EXECUTE, binding)
    binding.live_tool_specs.assert_called_once_with(EXECUTE)
    assert [s["name"] for s in after] == [s["name"] for s in before] + [
        "query_application_graph"
    ]
    assert next(s for s in after if s["name"] == "record_fact") == replacement
    assert after[-1] == additional
    assert live_tools.fgs_tools.specs(EXECUTE, original) == before


@pytest.mark.parametrize("response", [{"fact_id": "f1"}, {}, False])
def test_binding_handler_precedes_generic_tool_requirements(monkeypatch, response):
    conn, project, run = object(), object(), object()
    invocation = SimpleNamespace(
        tool_name="record_fact", arguments={"claim": "Object authorization gap"}
    )
    handler = Mock(return_value=response)
    scenario = SimpleNamespace(binding=binding_stub(handle_live_tool=handler))
    generic = Mock(side_effect=AssertionError("must not use the generic fact contract"))
    monkeypatch.setattr(live_tools.fgs_tools, "execute", generic)
    assert live_tools.execute(conn, project, run, invocation, scenario) is response
    handler.assert_called_once_with(conn, project, run, invocation, scenario)
    generic.assert_not_called()


@pytest.mark.parametrize("with_hook", [False, True])
def test_unhandled_binding_tool_uses_original_handler(monkeypatch, with_hook):
    binding = binding_stub()
    if with_hook:
        binding.handle_live_tool = Mock(return_value=None)
    scenario = SimpleNamespace(binding=binding)
    args = (object(), object(), object(), SimpleNamespace(tool_name="add_steps"), scenario)
    generic = Mock(return_value={"steps": [{"id": "i1"}]})
    monkeypatch.setattr(live_tools.fgs_tools, "execute", generic)
    assert live_tools.execute(*args) == {"steps": [{"id": "i1"}]}
    generic.assert_called_once_with(*args)


def test_unhandled_binding_and_generic_tools_delegate_to_product_tools(monkeypatch):
    binding = binding_stub(handle_live_tool=Mock(return_value=None))
    scenario = SimpleNamespace(binding=binding)
    invocation = SimpleNamespace(tool_name="get_asset_context", arguments={})
    args = (object(), object(), object(), invocation, scenario)
    generic = Mock(return_value=None)
    products = Mock(return_value={"items": []})
    monkeypatch.setattr(live_tools.fgs_tools, "execute", generic)
    monkeypatch.setattr(asset_tools, "execute", products)
    assert live_tools.execute(*args) == {"items": []}
    binding.handle_live_tool.assert_called_once_with(*args)
    generic.assert_called_once_with(*args)
    products.assert_called_once_with(*args[:-1], binding)


def schedule_fixture(monkeypatch, *, changed=True, runs=None, intents=None):
    """Exercise reconcile admission itself, with only persistence stubbed."""
    project = SimpleNamespace(id="p1", status=ProjectStatus.ACTIVE, capabilities=())
    state = {
        "phase": "solving",
        "active_goal_id": "g1",
        "next_reason_at": None,
        "frontier_revision": 2 if changed else 1,
        "reason_checkpoint_revision": 1,
    }
    runs = [] if runs is None else runs
    intents = [] if intents is None else intents
    binding = binding_stub()

    def draft(conn, project, state, runs, kind, intent, **kwargs):
        return SimpleNamespace(
            kind=kind,
            work_ref=intent["id"] if intent else None,
            context={},
            spec=SimpleNamespace(correlation=SimpleNamespace(task_kind=kind)),
        )

    scenario = SimpleNamespace(
        binding=binding,
        config=SimpleNamespace(max_scenario_attempts=3),
        expire_project=Mock(return_value=False),
        project_limit=Mock(return_value=3),
        draft_run=Mock(side_effect=draft),
        claim_draft=Mock(),
    )
    monkeypatch.setattr(scheduler.repo, "scope", lambda *a, **kw: (project, state))
    monkeypatch.setattr(scheduler.repo, "rows", lambda *a, **kw: intents)
    monkeypatch.setattr(scheduler.repo, "pending_triggers", Mock(return_value=[]))
    monkeypatch.setattr(scheduler, "list_runs", lambda *a, **kw: runs)
    monkeypatch.setattr(scheduler, "quota_failed", lambda run: False)
    monkeypatch.setattr(
        scheduler,
        "load_settings",
        lambda conn: SimpleNamespace(
            agent_runtime=SimpleNamespace(min_reason_interval_seconds=15)
        ),
    )
    monkeypatch.setattr(
        scheduler.graph,
        "claimable_steps",
        lambda *a, **kw: [i for i in intents if not i.get("claimed_run_id")],
    )
    return SimpleNamespace(
        scenario=scenario, project=project, state=state, runs=runs, intents=intents
    )


def task(id, *, claimed=None):
    return {
        "id": id,
        "goal_id": "g1",
        "concluded_at": None,
        "execution_json": {},
        "claimed_run_id": claimed,
    }


def execution(id, kind, status, *, work_ref="i1"):
    return SimpleNamespace(
        run_id=id,
        task_kind=kind,
        status=status,
        work_ref=work_ref,
        context={"goal_id": "g1"},
        llm_model_id="m1",
        spec=SimpleNamespace(resume_session_from=None, llm_model_id="m1"),
        finished_at=utc_now() - timedelta(seconds=60),
        updated_at=utc_now() - timedelta(seconds=60),
    )


def test_reconcile_admits_execute_and_due_decide(monkeypatch):
    fixture = schedule_fixture(monkeypatch, intents=[task("bootstrap")])
    drafts = scheduler.reconcile(fixture.scenario, object(), fixture.project, 3)
    kinds = [d.kind for d in drafts]
    assert EXECUTE in kinds and DECIDE in kinds
    assert fixture.scenario.claim_draft.call_count == len(drafts)


def test_stall_guard_still_wakes_idle_decisions(monkeypatch):
    fixture = schedule_fixture(
        monkeypatch,
        changed=False,
        runs=[execution("decide1", DECIDE, "succeeded")],
    )
    drafts = scheduler.reconcile(fixture.scenario, object(), fixture.project, 3)
    assert [d.kind for d in drafts] == [DECIDE]
    assert drafts[0].context["reason_cause"] == "idle"
    fixture.state["next_reason_at"] = utc_now() + timedelta(seconds=60)
    drafts = scheduler.reconcile(fixture.scenario, object(), fixture.project, 3)
    assert [d.kind for d in drafts] == [DECIDE]
    assert drafts[0].context["reason_cause"] == "idle"


def test_conclude_handoff_survives_when_no_new_slots(monkeypatch):
    fixture = schedule_fixture(
        monkeypatch,
        intents=[task("i1", claimed="exec1")],
        runs=[execution("exec1", EXECUTE, "succeeded")],
    )
    drafts = scheduler.reconcile(fixture.scenario, object(), fixture.project, 0)
    assert [d.kind for d in drafts] == [EXECUTE_CONCLUDE]


def test_no_second_decide_while_one_is_running(monkeypatch):
    fixture = schedule_fixture(
        monkeypatch,
        runs=[execution("decide1", DECIDE, "running")],
    )
    assert scheduler.reconcile(fixture.scenario, object(), fixture.project, 3) == []


def test_no_decide_without_a_due_decision(monkeypatch):
    fixture = schedule_fixture(monkeypatch, changed=False, intents=[task("i1")])
    drafts = scheduler.reconcile(fixture.scenario, object(), fixture.project, 3)
    assert [d.kind for d in drafts] == [EXECUTE]


def drafting_fixture(monkeypatch, options=None):
    binding = binding_stub(
        project_type=ProjectType.DAST, prompt_package=DAST_PROMPT_PACKAGE
    )
    # These tests supply the run options themselves (none: the shared default, {}).
    binding.run_options = Mock(return_value={} if options is None else options)
    scenario = scenario_module.InvestigationScenario.__new__(
        scenario_module.InvestigationScenario
    )
    scenario.binding = binding
    scenario.project_type = binding.project_type
    scenario.config = DispatcherServerConfig(
        base_url="", token="", callback_token="", runtime_profile="dast-local"
    )
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "Investigate assigned scope")
    models = Mock(return_value=["m1", "m2"])
    monkeypatch.setattr(scenario_drafting, "stage_models", models)
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_drafting.browser_policy, "identity_sessions", lambda *a: None)
    return SimpleNamespace(
        scenario=scenario,
        project=SimpleNamespace(
            id="proj_hooks", preferred_worker=None,
            elapsed_execution_seconds=lambda now: 0, capabilities=(),
        ),
        state={"active_goal_id": "g1", "frontier_revision": 1, "workspace_url": None},
        intent={"id": "i1"},
        models=models,
    )


@pytest.mark.parametrize(
    "runtime_kind,runtime_profile,environment_key",
    [
        ("docker", "source-runtime", "source/proj_hooks"),
        ("docker", "static-scan", "docker/proj_hooks"),
    ],
)
def test_run_options_are_applied_before_model_admission(
    monkeypatch, runtime_kind, runtime_profile, environment_key
):
    options = {
        "runtime": {
            "kind": runtime_kind,
            "profile": runtime_profile,
            "environment_key": environment_key,
        },
    }
    fixture = drafting_fixture(monkeypatch, options)
    seen = []

    def admit(spec, selected):
        assert spec.runtime.profile == runtime_profile
        assert spec.runtime.environment_key == environment_key
        seen.append(spec)
        return spec.llm_model_id == "m2"

    conn = object()
    draft = fixture.scenario.draft_run(
        conn, fixture.project, fixture.state, [], EXECUTE, fixture.intent, admit=admit
    )
    fixture.scenario.binding.run_options.assert_called_once_with(
        conn, fixture.project, fixture.state, EXECUTE, fixture.intent
    )
    fixture.models.assert_called_once_with(conn, "dast", EXECUTE, ())
    assert [s.llm_model_id for s in seen] == ["m1", "m2"]
    assert draft.spec == seen[-1]
    assert draft.context["model_stage"] == EXECUTE
    assert draft.context["goal_id"] == "g1"


def test_draft_uses_binding_live_tool_specs_when_run_options_do_not_override(
    monkeypatch,
):
    fixture = drafting_fixture(monkeypatch)
    extra = {
        "name": "query_source",
        "description": "Read source",
        "input_schema": {"type": "object"},
    }
    fixture.scenario.binding.live_tool_specs = Mock(return_value=[extra])
    draft = fixture.scenario.draft_run(
        object(), fixture.project, fixture.state, [], EXECUTE, fixture.intent
    )
    assert draft.spec.live_tools[-1].name == "query_source"
    assert draft.context["model_stage"] == EXECUTE


def test_resume_freezes_runtime_worker_and_model(monkeypatch):
    options = {
        "runtime": {
            "kind": "docker",
            "profile": "source-runtime",
            "environment_key": "source/proj_hooks",
        },
    }
    fixture = drafting_fixture(monkeypatch, options)
    first = fixture.scenario.draft_run(
        object(), fixture.project, fixture.state, [], EXECUTE, fixture.intent
    )
    parent = SimpleNamespace(
        run_id=first.spec.run_id,
        task_kind=EXECUTE,
        spec=first.spec,
        status="yielded",
        worker_profile=first.spec.worker_profile,
        context=first.context,
    )
    fixture.scenario.binding.run_options.return_value = {
        "runtime": {
            "kind": "docker",
            "profile": "changed-runtime",
            "environment_key": "other",
        },
    }
    fixture.project.preferred_worker = "changed-worker"
    fixture.models.reset_mock()
    draft = fixture.scenario.draft_run(
        object(),
        fixture.project,
        fixture.state,
        [parent],
        EXECUTE_CONCLUDE,
        fixture.intent,
        resume=parent.run_id,
    )
    fixture.models.assert_not_called()
    assert draft.spec.resume_session_from == parent.run_id
    assert draft.spec.runtime == first.spec.runtime
    assert draft.spec.worker_profile == first.spec.worker_profile
    assert draft.spec.llm_model_id == first.spec.llm_model_id
    assert draft.context["model_stage"] == EXECUTE


@pytest.mark.parametrize("model_stage", [None, "bootstrap", "audit", "poc"])
def test_quota_fallback_uses_recorded_model_stage(monkeypatch, model_stage):
    fixture = drafting_fixture(monkeypatch)
    parent = SimpleNamespace(
        task_kind=EXECUTE,
        context={"model_stage": model_stage} if model_stage else {},
        spec=SimpleNamespace(llm_model_id="m1"),
    )
    conn = object()
    assert fixture.scenario.quota_models(conn, fixture.project, parent, None) == ["m2"]
    fixture.models.assert_called_once_with(conn, "dast", model_stage or EXECUTE, ())

