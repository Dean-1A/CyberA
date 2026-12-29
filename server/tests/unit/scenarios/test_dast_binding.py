"""DAST binding hooks, registration and tool exposure (design §3, §10)."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pydantic import TypeAdapter, ValidationError

from cyber_agent.api.routes.projects import CreateProjectRequest
from cyber_agent.core.agent_runtime import AgentRuntimeSettings
from cyber_agent.core.model_settings import SettingsDocument, SettingsView
from cyber_agent.core.projects.models import ProjectType
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import (
    browser_policy,
    findings,
    live_tools,
    scenario_drafting,
    scenario_prompts,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation.assets import seed
from cyber_agent.scenarios.investigation.dast import adapter
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject
from cyber_agent.scenarios.investigation.fgs import results as fgs_results
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
)

REQUEST = {
    "project_type": "dast",
    "title": "Juice shop audit",
    "entry_url": "http://target.internal:8080/app",
    "scope_note": "授权来自内部安全测试申请单 #42",
}


def test_create_contract_and_entry_url_rejection():
    assert isinstance(
        TypeAdapter(CreateProjectRequest).validate_python(REQUEST), CreateDastProject
    )
    for changes in (
        {"entry_url": " "},
        {"entry_url": "ftp://target.internal"},
        {"entry_url": "http://user:pass@target.internal"},
        {"entry_url": "http://in_valid_host"},
        {"project_type": "other"},
        {"runtime_profile": "bad profile!"},
        {"runtime_profile": ""},
    ):
        with pytest.raises(ValidationError):
            CreateDastProject.model_validate({**REQUEST, **changes})
    assert CreateDastProject.model_validate(REQUEST).runtime_profile is None


def test_dast_settings_are_independent_and_old_documents_still_load():
    settings = SettingsDocument(
        stage_routes={"dast": {"reason": ["m1"], "explore": ["m1"]}}
    )
    assert settings.stage_routes["dast"]["reason"] == ["m1"]
    old = AgentRuntimeSettings(scenarios={"dast": {}})
    assert old.budget("dast", "execute").max_turns == 100


@pytest.mark.parametrize(
    ("workspace_url", "has_material"),
    [
        (None, False),
        ("https://files.invalid/ws", False),
        ("https://agent.invalid/api/dast/materials/" + "a" * 64, True),
    ],
)
def test_create_project_freezes_materials_and_prompts(
    monkeypatch, workspace_url, has_material
):
    from sqlalchemy import (
        Column,
        Integer,
        MetaData,
        Table,
        create_engine,
        insert,
        select,
    )

    from cyber_agent.persistence import tables as t

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_dast_entries,
        t.login_profiles,
        t.investigation_project_scopes,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    create = Mock()
    monkeypatch.setattr(adapter.repo, "create_project", create)
    monkeypatch.setattr(adapter, "stage_models", lambda *a, **kw: ["m1"])
    monkeypatch.setattr(seed, "set_status", Mock())
    binding = adapter.DastBinding(
        "dast",
        runtime_config=SimpleNamespace(runtime_kind="docker", runtime_profile="dast-runtime"), browser_runtime_profile="dast-owner",
    )
    project = SimpleNamespace(id="proj_" + "a" * 32)
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(project_id=project.id)
        )
        body = {**REQUEST, "workspace_url": workspace_url}
        binding.create_project(conn, project, body)
        entry_host = conn.execute(
            select(t.investigation_dast_entries.c.entry_host)
        ).scalar_one()
        realm = conn.execute(
            select(t.investigation_projects.c.asset_realm)
        ).scalar_one()
        runtime_pin = conn.execute(
            select(t.investigation_projects.c.runtime_spec_json)
        ).scalar_one()
    assert entry_host == "target.internal"
    assert realm == "dast-shared"
    # Dispatch uses the creation-time selection even if server defaults change.
    binding.runtime_config.runtime_profile = "another-runtime"
    for kind in (DECIDE, EXECUTE, EXECUTE_CONCLUDE):
        frozen = binding.run_options(
            None, project,
            {"runtime_spec_json": runtime_pin}, kind, None,
        )["runtime"]
        assert frozen.profile == "dast-owner"
    request = create.call_args.args[2]
    assert REQUEST["entry_url"] in request["origin"]
    assert REQUEST["scope_note"] in request["origin"]
    assert request["workspace_url"] == workspace_url
    for marker in ("补充材料", "/home/user/materials/", "`dast-recon-artifact-reverse`", "rea --help"):
        assert (marker in request["origin"]) == has_material
        for template in request["prompts"].values():
            rendered = scenario_prompts.render_prompt(
                template, {"origin": request["origin"]}
            )
            assert (marker in rendered) == has_material
    assert "黑盒渗透测试" in request["goal"]
    assert "主要攻击面" in request["goal"]
    assert set(request["prompts"]) == {"decide", "execute", "execute_conclude"}
    assert "record_observations" in binding.agent_instructions()

    assert "补充授权说明" in request["origin"]
    assert "本项目没有测试账号" in request["origin"]  # omitted account_mode: anonymous

    # The account mode frames the agent's login plan and each account's state.
    expected = {
        "none": ("没有测试账号", ("none", "none")),
        "single": ("没有账号 B，不规划需要两个账号的跨身份", ("expected", "none")),
        "dual": ("遇到登录先争取登录", ("expected", "expected")),
    }
    for mode, (wording, states) in expected.items():
        with engine.begin() as conn:
            binding.create_project(
                conn, project, {**REQUEST, "account_mode": mode, "scope_note": None}
            )
            row = conn.execute(
                select(
                    t.investigation_projects.c.account_a_state,
                    t.investigation_projects.c.account_b_state,
                )
            ).one()
            scopes = conn.execute(select(t.investigation_project_scopes)).all()
        origin = create.call_args.args[2]["origin"]
        assert wording in origin and tuple(row) == states, mode
        assert "补充授权说明" not in origin  # empty note leaves no dangling heading
        assert "直接支撑的网关与后端服务，切勿横向移动" in origin
        assert scopes == []  # Creation declares no domain/CIDR scope.
    with pytest.raises(ValidationError):
        CreateDastProject.model_validate({**REQUEST, "account_mode": "triple"})
    for retired in ({"authorized_domains": ["corp.example"]}, {"authorized_cidrs": ["10.0.0.0/8"]}):
        with pytest.raises(ValidationError):
            CreateDastProject.model_validate({**REQUEST, **retired})


@pytest.mark.parametrize("runtime_profile", [None, "dast-android-v1"])
def test_create_project_pins_requested_runtime_profile(monkeypatch, runtime_profile):
    """body.runtime_profile overrides the deployment browser profile; unset keeps it."""
    from sqlalchemy import (
        Column,
        Integer,
        MetaData,
        Table,
        create_engine,
        insert,
        select,
    )

    from cyber_agent.persistence import tables as t

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_dast_entries,
        t.login_profiles,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    monkeypatch.setattr(adapter.repo, "create_project", Mock())
    monkeypatch.setattr(adapter, "stage_models", lambda *a, **kw: ["m1"])
    binding = adapter.DastBinding(
        "dast",
        runtime_config=SimpleNamespace(runtime_kind="docker", runtime_profile="dast-runtime"), browser_runtime_profile="dast-owner",
    )
    project = SimpleNamespace(id="proj_" + "b" * 32)
    body = {**REQUEST, "runtime_profile": runtime_profile}
    with engine.begin() as conn:
        conn.execute(insert(t.investigation_projects).values(project_id=project.id))
        binding.create_project(conn, project, body)
        pin = conn.execute(
            select(t.investigation_projects.c.runtime_spec_json)
        ).scalar_one()
    expected = runtime_profile or "dast-owner"
    assert pin["profile"] == expected


def test_new_project_accounts_start_from_the_default_contacts(monkeypatch, tmp_path):
    from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert

    from cyber_agent.persistence import tables as t
    from cyber_agent.scenarios.investigation.dast import accounts

    monkeypatch.setenv("CYBER_AGENT_ACCOUNT_KEY_FILE", str(tmp_path / "private.key"))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_dast_entries,
        t.login_profiles,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    monkeypatch.setattr(adapter.repo, "create_project", Mock())
    monkeypatch.setattr(adapter, "stage_models", lambda *a, **kw: ["m1"])
    binding = adapter.DastBinding(
        "dast",
        runtime_config=SimpleNamespace(runtime_kind="docker", runtime_profile="dast-runtime"), browser_runtime_profile="dast-owner",
    )

    def create(number, **body):
        project = SimpleNamespace(id="proj_" + str(number) * 32)
        with engine.begin() as conn:
            conn.execute(insert(t.investigation_projects).values(project_id=project.id))
            binding.create_project(conn, project, {**REQUEST, **body})
            return [accounts.load(conn, project.id, account) for account in ("A", "B")]

    # Without default contacts there is nothing to fill in: the user is asked.
    assert create(1, account_mode="dual") == [{}, {}]
    # Sign-up is an operator takeover; the create request has no option for it.
    with pytest.raises(ValidationError):
        create(2, account_mode="dual", allow_registration=False)
    with engine.begin() as conn:
        accounts.configure_default(conn, "A", accounts.Contacts(phone="13800001234"))
    a, b = create(3, account_mode="dual")
    assert a == {"phone": "13800001234", "automatic_login": True,
                 "allowed_sites": ["http://target.internal:8080"]}
    assert b == {}  # B has no default contacts
    # The omitted default and an explicit none never seed accounts.
    assert create(5) == [{}, {}]
    assert create(6, account_mode="none") == [{}, {}]
    # Later changes to the default do not reach an existing project.
    with engine.begin() as conn:
        accounts.remove_default(conn, "A")
        assert accounts.load(conn, "proj_" + "3" * 32, "A")["phone"] == "13800001234"


def test_create_project_fails_fast_without_model_routes(monkeypatch):
    create = Mock()
    monkeypatch.setattr(adapter.repo, "create_project", create)
    monkeypatch.setattr(adapter, "stage_models", lambda *a, **kw: [])
    binding = adapter.DastBinding(
        None,
        runtime_config=SimpleNamespace(runtime_kind="docker", runtime_profile="dast-runtime"), browser_runtime_profile="dast-owner",
    )
    with pytest.raises(repo.SolvingConflict, match="model routes"):
        binding.create_project("conn", SimpleNamespace(id="proj_" + "a" * 32), REQUEST)
    create.assert_not_called()


def test_timed_out_uses_wall_clock_budget():
    from datetime import timedelta

    from tests.binding_support import project_stub

    binding = adapter.DastBinding(None)
    fresh = project_stub(created_at=utc_now())
    stale = project_stub(created_at=utc_now() - timedelta(seconds=3601))
    assert not binding.timed_out(fresh, 3600)
    assert binding.timed_out(stale, 3600)


@pytest.mark.parametrize("kind", [DECIDE, EXECUTE, EXECUTE_CONCLUDE])
def test_dast_exposes_product_tools(kind):
    binding = adapter.DastBinding(None)
    names = {tool["name"] for tool in live_tools.tool_specs(kind, binding)}
    final = {tool["name"] for tool in fgs_results.tool_specs(kind, binding.result_models)}
    assert {"get_graph", "get_node", "get_asset_context"} <= names
    assert not names & final
    if kind == DECIDE:
        assert {"add_steps", "propose_completion"} <= names
        assert not names & {"record_observations", "report_finding", "withdraw_finding"}
    else:
        assert {"record_observations", "report_finding", "withdraw_finding"} <= names


def test_validate_completion_checks_evidence_coverage_and_finding_quality(monkeypatch):
    monkeypatch.setattr(
        adapter.repo, "validate_sources", lambda conn, pid, facts: None
    )
    monkeypatch.setattr(
        adapter.repo,
        "scope",
        lambda conn, pid: (None, {"active_goal_id": "g001"}),
    )
    binding = adapter.DastBinding(None)
    project = SimpleNamespace(id="proj_" + "a" * 32)
    verified = SimpleNamespace(
        from_facts=["origin", "fact_1"], description="findings delivered"
    )
    monkeypatch.setattr(adapter, "untested_target_assets", lambda conn, pid: [])
    monkeypatch.setattr(
        adapter.repo,
        "rows",
        lambda conn, table, pid: [
            {"goal_id": "g001", "status": "achieved"},
            {"goal_id": "g001", "status": "abandoned"},
        ],
    )
    monkeypatch.setattr(
        findings, "summaries",
        lambda *a, **kw: {"total": 4, "items": [], "next_cursor": None},
    )
    monkeypatch.setattr(
        findings, "thin_critical_high", lambda *a, **k: ["#9 单链接高危"]
    )
    with pytest.raises(repo.SolvingConflict, match="fact anchors"):
        binding.validate_completion("conn", project, verified)

    monkeypatch.setattr(findings, "thin_critical_high", lambda *a, **k: [])
    monkeypatch.setattr(
        findings, "root_severity_counts", lambda *a, **k: {"critical": 1, "high": 3}
    )
    binding.validate_completion("conn", project, verified)

    monkeypatch.setattr(
        adapter.repo,
        "rows",
        lambda conn, table, pid: [{"goal_id": "g001", "status": "open"}],
    )
    with pytest.raises(repo.SolvingConflict, match="open"):
        binding.validate_completion("conn", project, verified)

    monkeypatch.setattr(
        adapter.repo,
        "rows",
        lambda conn, table, pid: [
            {"goal_id": "g001", "status": "achieved"},
            {"goal_id": "g001", "status": "abandoned"},
        ],
    )
    monkeypatch.setattr(
        adapter, "untested_target_assets", lambda conn, pid: ["asset_1"]
    )
    with pytest.raises(repo.SolvingConflict, match="lack project coverage"):
        binding.validate_completion("conn", project, verified)


def test_capabilities_grant_asset_intel_to_dast():
    from cyber_agent.core.projects.models import CAPABILITIES

    assert "asset_intel" in CAPABILITIES[ProjectType.DAST]


def test_scenario_draft_uses_default_runtime_profile(monkeypatch):
    from cyber_agent.core.runs.client import DispatcherServerConfig

    monkeypatch.delenv("CYBER_AGENT_FEISHU_WEBHOOK_URL", raising=False)
    config = DispatcherServerConfig(base_url="", token="", callback_token="")
    scenario = adapter.DastScenario(object(), config)
    assert scenario.binding.approval_profile == "dast"
    scenario.binding = adapter.DastBinding(None)  # approvals off for the draft check
    monkeypatch.setattr(scenario_drafting, "stage_models", lambda *a, **kw: ["m1"])
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario, "project_limit", lambda conn: 2)
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "audit target")
    project = SimpleNamespace(
        id="proj_" + "a" * 32, preferred_worker=None, elapsed_execution_seconds=lambda now: 0
    )
    pin = browser_policy.default_runtime(project.id, scenario.config)
    state = {"active_goal_id": "g001", "frontier_revision": 1, "workspace_url": None,
             "runtime_spec_json": pin.model_dump(mode="json")}
    draft = scenario.draft_run(None, project, state, [], DECIDE, None)
    assert draft.spec.runtime.profile == "dast-local"
    assert draft.spec.correlation.scenario == "dast"
    assert draft.spec.approval_profile is None


@pytest.mark.parametrize(
    "scenario_worker, preferred, expected",
    [(None, None, "pi-primary"), ("pi-scenario", None, "pi-scenario"), ("pi-scenario", "pi-mine", "pi-mine")],
)
def test_worker_is_project_then_scenario_then_deployment(monkeypatch, scenario_worker, preferred, expected):
    from cyber_agent.core.runs.client import DispatcherServerConfig

    monkeypatch.delenv("CYBER_AGENT_FEISHU_WEBHOOK_URL", raising=False)
    if scenario_worker:
        monkeypatch.setenv("CYBER_AGENT_DAST_WORKER_PROFILE", scenario_worker)
    else:
        monkeypatch.delenv("CYBER_AGENT_DAST_WORKER_PROFILE", raising=False)
    config = DispatcherServerConfig(base_url="", token="", callback_token="", worker_profile="pi-primary")
    scenario = adapter.DastScenario(object(), config)
    scenario.binding = adapter.DastBinding(None)
    monkeypatch.setattr(scenario_drafting, "stage_models", lambda *a, **kw: ["m1"])
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario, "project_limit", lambda conn: 2)
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "audit target")
    project = SimpleNamespace(
        id="proj_" + "a" * 32, preferred_worker=preferred,
        elapsed_execution_seconds=lambda now: 0,
    )
    pin = browser_policy.default_runtime(project.id, scenario.config)
    state = {"active_goal_id": "g001", "frontier_revision": 1, "workspace_url": None,
             "runtime_spec_json": pin.model_dump(mode="json")}
    draft = scenario.draft_run(None, project, state, [], DECIDE, None)
    assert draft.spec.worker_profile == expected


def test_model_recovery_follows_the_retained_workspace():
    from cyber_agent.core.projects.models import CAPABILITIES

    # Recovery resumes sessions in the failed project's workspace.
    assert {kind for kind, caps in CAPABILITIES.items() if "model_recovery" in caps} == {
        kind for kind, caps in CAPABILITIES.items() if "report_workspace" in caps
    } == set(ProjectType)


def test_report_workspace_and_reproduction_follow_scene_behaviour():
    from cyber_agent.core.projects.models import CAPABILITIES

    # The target-facing scenes keep a completed project's workspace and
    # let the report Agent write and run PoCs there.
    retained = {ProjectType.DAST}
    assert {kind for kind, caps in CAPABILITIES.items() if "report_workspace" in caps} == retained
    assert {kind for kind, caps in CAPABILITIES.items() if "report_reproduction" in caps} == retained


def test_runtime_profiles_default_follows_the_dast_binding():
    from cyber_agent.api.routes.projects import runtime_profiles

    binding = SimpleNamespace(browser_runtime_profile="dast-project-browser")
    scenarios = SimpleNamespace(get=lambda project_type: SimpleNamespace(binding=binding))
    container = SimpleNamespace(scenarios=scenarios, coordinator=None)
    assert runtime_profiles(container) == {"profiles": [], "default": "dast-project-browser"}


@pytest.mark.parametrize("services, expected", [
    (None, ["dast-local", "dast-project-browser"]),
    (["dast-project-browser"], ["dast-project-browser"]),
])
def test_runtime_profiles_offers_only_reported_browser_service_profiles(services, expected):
    from cyber_agent.api.routes.projects import runtime_profiles

    binding = SimpleNamespace(browser_runtime_profile="dast-project-browser")
    capabilities = SimpleNamespace(
        runtime_profiles=["dast-local", "dast-project-browser"],
        browser_service_runtime_profiles=services,
    )
    container = SimpleNamespace(
        scenarios=SimpleNamespace(project_types=(ProjectType.DAST,), get=lambda _: SimpleNamespace(binding=binding)),
        coordinator=SimpleNamespace(client=SimpleNamespace(capabilities=lambda: capabilities)),
    )
    assert runtime_profiles(container)["profiles"] == expected


@pytest.mark.parametrize("profile, services, status", [
    ("dast-project-browser-alt", ["dast-project-browser", "dast-project-browser-alt"], None),
    ("dast-local", ["dast-project-browser"], 422),
    ("dast-local", None, None),
    ("missing", None, 422),
])
def test_create_rejects_a_runtime_profile_without_the_browser_service(profile, services, status):
    from fastapi import HTTPException

    from cyber_agent.api.routes.projects import _require_runtime_profile

    capabilities = SimpleNamespace(
        runtime_profiles=["dast-local", "dast-project-browser", "dast-project-browser-alt"],
        browser_service_runtime_profiles=services,
    )
    container = SimpleNamespace(coordinator=SimpleNamespace(client=SimpleNamespace(capabilities=lambda: capabilities)))
    if status is None:
        _require_runtime_profile(container, profile)
    else:
        with pytest.raises(HTTPException) as error:
            _require_runtime_profile(container, profile)
        assert error.value.status_code == status
