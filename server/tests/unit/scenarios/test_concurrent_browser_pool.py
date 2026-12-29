"""Unit tests for P2-C4: Concurrent Isolated Browser Context Pool, Scheduler
Rollback & Budget Stop Guard, and Role-Specialized Tier-1 Executor Context Slices."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus, ProjectType
from cyber_agent.scenarios.investigation import browser_policy as policy
from cyber_agent.scenarios.investigation import executor_roles
from cyber_agent.scenarios.investigation.fgs import scheduler
from cyber_agent.scenarios.investigation.fgs.kinds import EXECUTE, EXECUTE_CONCLUDE
from tests.binding_support import binding_stub


def _step(
    intent_id: str,
    *,
    requires_browser=None,
    browser_mode: str | None = None,
    goal_id: str = "g1",
    claimed_run_id: str | None = None,
    concluded_at: str | None = None,
    execution_json: dict | None = None,
) -> dict:
    return {
        "id": intent_id,
        "goal_id": goal_id,
        "requires_browser": requires_browser,
        "browser_mode": browser_mode,
        "claimed_run_id": claimed_run_id,
        "concluded_at": concluded_at,
        "execution_json": execution_json or {},
    }


def _run(
    run_id: str,
    work_ref: str,
    *,
    kind: str = EXECUTE,
    status: str = "running",
    access: str | None = "project",
    goal_id: str = "g1",
    browser_release_pending: bool | None = None,
):
    context = {"goal_id": goal_id, "segment": 0}
    if browser_release_pending is not None:
        context["browser_release_pending"] = browser_release_pending
    return SimpleNamespace(
        run_id=run_id,
        work_ref=work_ref,
        task_kind=kind,
        status=status,
        context=context,
        llm_model_id="m1",
        spec=SimpleNamespace(
            llm_model_id="m1",
            resume_session_from=None,
            execution=SimpleNamespace(browser_access=access),
        ),
    )


def _run_reconcile(
    monkeypatch,
    candidates: list[dict],
    *,
    history=(),
    capability_flags_json: dict | None = None,
    project_capabilities=CAPABILITIES[ProjectType.DAST],
    capacity: int = 6,
    project_limit: int = 8,
    state_overrides: dict | None = None,
    budget_hook=None,
):
    state = {
        "phase": "solving",
        "active_goal_id": "g1",
        "next_reason_at": None,
        "reason_checkpoint_revision": 1,
        "frontier_revision": 1,
        "capability_flags_json": capability_flags_json,
        **(state_overrides or {}),
    }
    project = SimpleNamespace(
        id="proj_" + "b" * 32,
        status=ProjectStatus.ACTIVE,
        capabilities=project_capabilities,
    )
    monkeypatch.setattr(scheduler.repo, "scope", lambda *a, **kw: (project, state))
    monkeypatch.setattr(scheduler.repo, "rows", lambda *a, **kw: candidates)
    monkeypatch.setattr(scheduler, "list_runs", lambda *a: list(history))
    monkeypatch.setattr(
        scheduler,
        "load_settings",
        lambda *a: SimpleNamespace(
            agent_runtime=SimpleNamespace(min_reason_interval_seconds=15)
        ),
    )
    monkeypatch.setattr(
        scheduler.graph,
        "claimable_steps",
        lambda *a, **kw: [
            item
            for item in candidates
            if item.get("goal_id") in {None, state["active_goal_id"]}
            and not item.get("claimed_run_id")
            and not item.get("concluded_at")
        ],
    )
    claims = []

    def draft(conn, proj, st, runs, kind, intent, **kwargs):
        return SimpleNamespace(
            work_ref=intent["id"] if intent else None,
            context={},
            spec=SimpleNamespace(correlation=SimpleNamespace(task_kind=kind)),
        )

    scenario = SimpleNamespace(
        binding=binding_stub(),
        config=SimpleNamespace(max_scenario_attempts=3),
        expire_project=lambda *a: False,
        project_limit=lambda *a: project_limit,
        draft_run=draft,
        claim_draft=lambda conn, proj, d: claims.append(d),
    )
    if budget_hook is not None:
        scenario.budget_exhausted = budget_hook

    selected = scheduler.reconcile(scenario, None, project, capacity)
    assert selected == claims
    return [(d.spec.correlation.task_kind, d.work_ref) for d in selected]


# ---------------------------------------------------------------------------
# browser_policy tests
# ---------------------------------------------------------------------------


def test_browser_mode_resolution_and_feature_flag_rollback():
    assert policy.BROWSER_MODES == ("shared_project", "isolated_context", "none")

    # Explicit modes
    assert policy.browser_mode_for(_step("s1", browser_mode="shared_project")) == "shared_project"
    assert policy.browser_mode_for(_step("s2", browser_mode="isolated_context")) == "isolated_context"
    assert policy.browser_mode_for(_step("s3", browser_mode="none")) == "none"

    # Rollback when isolated_enabled=False degrades isolated_context -> shared_project
    assert (
        policy.browser_mode_for(_step("s2", browser_mode="isolated_context"), isolated_enabled=False)
        == "shared_project"
    )
    assert policy.access_for(EXECUTE, _step("s2", browser_mode="isolated_context"), isolated_enabled=True) == "none"
    assert policy.access_for(EXECUTE, _step("s2", browser_mode="isolated_context"), isolated_enabled=False) == "project"

    # Legacy requires_browser fallback
    assert policy.browser_mode_for(_step("l1", requires_browser=True)) == "shared_project"
    assert policy.browser_mode_for(_step("l2", requires_browser=None)) == "shared_project"
    assert policy.browser_mode_for(_step("l3", requires_browser=False)) == "none"
    assert policy.access_for(EXECUTE, _step("l1", requires_browser=True)) == "project"
    assert policy.access_for(EXECUTE, _step("l3", requires_browser=False)) == "none"
    assert policy.access_for(EXECUTE_CONCLUDE, _step("s1", browser_mode="shared_project")) == "none"


def test_browser_holders_ignores_isolated_context_when_enabled_and_holds_on_rollback():
    iso_step = _step("iso1", browser_mode="isolated_context", claimed_run_id="r-iso")
    iso_run = _run("r-iso", "iso1", status="running", access="none")

    # Enabled: isolated_context does NOT hold the shared master browser.
    assert (
        policy.browser_holders([iso_run], [iso_step], active_goal_id="g1", isolated_enabled=True)
        == set()
    )
    # Rollback disabled: isolated_context degrades to shared_project and holds the slot.
    assert (
        policy.browser_holders([iso_run], [iso_step], active_goal_id="g1", isolated_enabled=False)
        == {"r-iso"}
    )


# ---------------------------------------------------------------------------
# Scheduler concurrent browser pool, rollback, and budget guard tests
# ---------------------------------------------------------------------------


def test_multiple_isolated_context_steps_run_concurrently_alongside_shared_login_browser(monkeypatch):
    login_step = _step("login1", browser_mode="shared_project", claimed_run_id="r-login")
    login_run = _run("r-login", "login1", status="running", access="project")

    candidates = [
        login_step,
        _step("shared2", browser_mode="shared_project"),
        _step("iso1", browser_mode="isolated_context"),
        _step("iso2", browser_mode="isolated_context"),
        _step("iso3", browser_mode="isolated_context"),
        _step("http1", browser_mode="none"),
    ]
    dispatched = _run_reconcile(
        monkeypatch,
        candidates,
        history=[login_run],
        capability_flags_json={"isolated_browser_contexts": True},
    )
    # shared2 MUST wait on login1, while iso1, iso2, iso3 and http1 all run concurrently!
    assert dispatched == [
        (EXECUTE, "iso1"),
        (EXECUTE, "iso2"),
        (EXECUTE, "iso3"),
        (EXECUTE, "http1"),
    ]


def test_isolated_context_runs_do_not_block_master_shared_project_login(monkeypatch):
    iso_running_step = _step("iso-active", browser_mode="isolated_context", claimed_run_id="r-iso")
    iso_running = _run("r-iso", "iso-active", status="running", access="none")

    candidates = [
        iso_running_step,
        _step("login-takeover", browser_mode="shared_project"),
        _step("iso-next", browser_mode="isolated_context"),
    ]
    dispatched = _run_reconcile(
        monkeypatch,
        candidates,
        history=[iso_running],
        capability_flags_json={"isolated_browser_contexts": True},
    )
    assert dispatched == [
        (EXECUTE, "login-takeover"),
        (EXECUTE, "iso-next"),
    ]


def test_rollback_when_isolated_browser_contexts_flag_disabled(monkeypatch):
    # Case A: Shared login browser is busy -> all isolated_context steps wait!
    login_step = _step("login1", browser_mode="shared_project", claimed_run_id="r-login")
    login_run = _run("r-login", "login1", status="running", access="project")
    candidates = [
        login_step,
        _step("iso1", browser_mode="isolated_context"),
        _step("iso2", browser_mode="isolated_context"),
        _step("http1", browser_mode="none"),
    ]
    dispatched_busy = _run_reconcile(
        monkeypatch,
        candidates,
        history=[login_run],
        capability_flags_json={"isolated_browser_contexts": False},
    )
    assert dispatched_busy == [(EXECUTE, "http1")]

    # Case B: Browser is free -> isolated_context degrades to shared_project, serializing to 1!
    dispatched_free = _run_reconcile(
        monkeypatch,
        [
            _step("iso1", browser_mode="isolated_context"),
            _step("iso2", browser_mode="isolated_context"),
            _step("http1", browser_mode="none"),
        ],
        history=[],
        capability_flags_json={"isolated_browser_contexts": False},
    )
    assert dispatched_free == [
        (EXECUTE, "iso1"),
        (EXECUTE, "http1"),
    ]


def test_budget_exhausted_guard_halts_new_execute_while_preserving_conclude(monkeypatch):
    finished_step = _step("done1", browser_mode="none", claimed_run_id="r-done")
    finished_run = _run("r-done", "done1", status="succeeded", access="none")
    candidates = [
        finished_step,
        _step("new1", browser_mode="isolated_context"),
        _step("new2", browser_mode="none"),
    ]

    # Via project state flag
    dispatched_state = _run_reconcile(
        monkeypatch,
        candidates,
        history=[finished_run],
        state_overrides={"budget_exhausted": True},
    )
    assert dispatched_state == [(EXECUTE_CONCLUDE, "done1")]

    # Via optional scenario hook
    dispatched_hook = _run_reconcile(
        monkeypatch,
        candidates,
        history=[finished_run],
        budget_hook=lambda conn, project, state: True,
    )
    assert dispatched_hook == [(EXECUTE_CONCLUDE, "done1")]


# ---------------------------------------------------------------------------
# Tier-1 Role-Specialized Executor tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "title, desc, expected",
    [
        ("Unpack webpack bundle", "Extract routes from JS sourcemap and enumerate APIs", "recon_unpacker"),
        ("Horizontal IDOR check", "Compare Account A and Account B access to /api/orders/{id}", "authz_logic"),
        ("水平越权测试", "使用账号A和账号B验证订单接口权限", "authz_logic"),
        ("Test signing harness", "Analyze GraphQL parameter validation with crypto signature harness", "injection_protocol"),
        ("Chain primitives", "Combine verified SSRF primitive with internal admin pivot", "chain_exploiter"),
        ("Skeptic verify", "Independently reproduce finding and check for false positive", "skeptic_verifier"),
        ("对抗复现", "对高危漏洞进行证伪和复核", "skeptic_verifier"),
        ("Explore target", "Investigate general behavior of landing page", "general"),
    ],
)
def test_classify_role_heuristics_and_explicit_override(title, desc, expected):
    assert executor_roles.classify_role(desc, title=title) == expected
    assert (
        executor_roles.classify_role(desc, title=title, requested_role="authz_logic")
        == "authz_logic"
    )
    assert executor_roles.classify_role("", title="", requested_role="invalid_role") == "general"


def test_role_context_slices_are_focused_and_redacted():
    assets = [
        {"id": "a1", "kind": "web_origin", "label": "https://app.target.test", "scope_status": "in_scope"},
        {"id": "a2", "kind": "endpoint", "label": "GET /api/orders/{id}", "scope_status": "in_scope"},
    ]
    traffic = [
        {
            "traffic_id": "tr1",
            "method": "GET",
            "url": "https://app.target.test/api/orders/10042?token=secret123&page=1",
            "identity": "A",
            "status": 200,
            "response_bytes": 412,
            "headers": {"Authorization": "Bearer secret-jwt", "Accept": "application/json"},
            "request_json": {"filter": {"owner_id": 1001}},
        },
        {
            "traffic_id": "tr2",
            "method": "GET",
            "url": "https://app.target.test/api/orders/10042?token=secret123&page=1",
            "identity": "B",
            "status": 200,
            "response_bytes": 412,
            "headers": {"Cookie": "sid=bob-secret"},
        },
    ]
    object_pool = [{"kind": "order_id", "value": "ORD-10042", "owner": "A"}]
    harnesses = [{"id": "h1", "name": "hmac_signer", "harness_kind": "signing"}]
    primitives = [
        {"id": "p1", "kind": "authz_bypass", "asset_id": "a2", "status": "active", "summary": "IDOR"},
        {"id": "p2", "kind": "info_leak", "asset_id": "a1", "status": "active", "summary": "Config"},
        {"id": "p3", "kind": "old_lead", "asset_id": "a1", "status": "invalidated", "summary": "Invalidated"},
        {"id": "p4", "kind": "older_lead", "asset_id": "a1", "status": "superseded", "summary": "Superseded"},
    ]
    hypotheses = [{"id": "hy1", "title": "Cross-account order read", "primitive_ids": ["p1", "p2"]}]

    # authz_logic slice
    authz = executor_roles.build_role_context_slice(
        "authz_logic",
        assets=assets,
        traffic_samples=traffic,
        object_pool=object_pool,
        harnesses=harnesses,
        primitives=primitives,
        hypotheses=hypotheses,
    )
    assert authz["role"] == "authz_logic"
    assert len(authz["multi_identity_matrix"]) == 1
    assert set(authz["multi_identity_matrix"][0]["identities"].keys()) == {"A", "B"}
    assert authz["domain_object_pool"] == object_pool
    assert "harnesses" not in authz
    assert "secret-jwt" not in json.dumps(authz)
    assert "bob-secret" not in json.dumps(authz)

    # injection_protocol slice
    inj = executor_roles.build_role_context_slice(
        "injection_protocol",
        assets=assets,
        traffic_samples=traffic,
        object_pool=object_pool,
        harnesses=harnesses,
        primitives=primitives,
        hypotheses=hypotheses,
    )
    assert inj["role"] == "injection_protocol"
    assert inj["signing_harnesses"] == harnesses
    assert "filter.owner_id" in inj["parameter_trees"][0]["body_param_paths"]
    assert inj["parameter_trees"][0]["query_params"]["token"] == ["[REDACTED]"]
    assert inj["parameter_trees"][0]["headers"]["Authorization"] == "[REDACTED]"
    assert "object_pool" not in inj

    # chain_exploiter slice
    chain = executor_roles.build_role_context_slice(
        "chain_exploiter",
        assets=assets,
        primitives=primitives,
        harnesses=harnesses,
        hypotheses=hypotheses,
    )
    assert chain["role"] == "chain_exploiter"
    # Retired primitive is filtered out of hot_primitives.
    assert [p["id"] for p in chain["hot_primitives"]] == ["p1", "p2"]
    assert len(chain["chain_opportunities"]) >= 2

    # recon_unpacker slice
    recon = executor_roles.build_role_context_slice(
        "recon_unpacker",
        assets=assets,
        traffic_samples=traffic,
        object_pool=object_pool,
        primitives=primitives,
    )
    assert recon["role"] == "recon_unpacker"
    assert "primitives" not in recon
    assert "object_pool" not in recon


def test_skeptic_verifier_enforces_strict_zero_history_isolation():
    secret_reasoning_marker = "PRIOR_EXECUTE_CHAIN_OF_THOUGHT_DO_NOT_LEAK"
    claim = {
        "id": "f-99",
        "title": "Horizontal IDOR on /api/orders/{id}",
        "claim": "Account B can read Account A's order ORD-10042",
        "reasoning": secret_reasoning_marker,
        "execute_history": [{"step": "s1", "notes": secret_reasoning_marker}],
        "scratchpad": secret_reasoning_marker,
    }
    poc = {
        "method": "GET",
        "url": "https://app.target.test/api/orders/10042",
        "headers": {"Cookie": "sid=raw-cookie-must-redact"},
        "agent_notes": secret_reasoning_marker,
    }
    baseline_traffic = [
        {
            "traffic_id": "tr-base",
            "evidence_role": "baseline",
            "url": "https://app.target.test/api/orders/10042",
            "status": 200,
            "headers": {"Authorization": "Bearer top-secret"},
            "chain_of_thought": secret_reasoning_marker,
        },
        {
            "traffic_id": "tr-noise",
            "evidence_role": "exploration_noise",
            "url": "https://app.target.test/static/app.js",
        },
    ]

    slice_data = executor_roles.build_role_context_slice(
        "skeptic_verifier",
        assets=[
            {"id": "a1", "kind": "web_origin", "label": "https://app.target.test", "scope_status": "in_scope"},
            {"id": "a2", "kind": "web_origin", "label": "https://other.test", "scope_status": "out_of_scope"},
        ],
        traffic_samples=baseline_traffic,
        object_pool=[{"kind": "order_id", "value": "ORD-10042"}],
        harnesses=[{"id": "h1", "name": "signer"}],
        primitives=[{"id": "p1", "kind": "idor"}],
        hypotheses=[{"id": "hy1", "title": "prior hypothesis"}],
        finding_claim=claim,
        poc=poc,
        prior_execute_history=[{"step_id": "i001", "thought": secret_reasoning_marker}],
    )

    assert slice_data["role"] == "skeptic_verifier"
    assert slice_data["isolated_history"] is True
    assert set(slice_data["included_sections"]) == {
        "finding_claim",
        "poc",
        "baseline_traffic",
        "authorization_scope",
    }
    assert "prior_execute_history" not in slice_data
    assert "primitives" not in slice_data
    assert "object_pool" not in slice_data
    assert "harnesses" not in slice_data
    assert "hypotheses" not in slice_data

    # Only baseline traffic and in-scope assets are present.
    assert [t["traffic_id"] for t in slice_data["baseline_traffic"]] == ["tr-base"]
    assert [a["id"] for a in slice_data["authorization_scope"]] == ["a1"]

    serialized = json.dumps(slice_data)
    assert secret_reasoning_marker not in serialized
    assert "raw-cookie-must-redact" not in serialized
    assert "top-secret" not in serialized


def test_role_prompt_addon_covers_all_roles():
    for role in executor_roles.EXECUTOR_ROLES:
        addon = executor_roles.role_prompt_addon(role)
        assert isinstance(addon, str) and len(addon) > 20
    assert executor_roles.role_prompt_addon("unknown_role") == executor_roles.role_prompt_addon("general")


def test_step_draft_and_create_intent_persist_browser_mode_and_executor_role():
    from datetime import UTC, datetime

    from sqlalchemy import (
        JSON,
        Boolean,
        Column,
        DateTime,
        Integer,
        MetaData,
        String,
        Table,
        Text,
        create_engine,
        insert,
    )

    from cyber_agent.persistence import tables as t
    from cyber_agent.scenarios.investigation.fgs import graph as fgs_graph
    from cyber_agent.scenarios.investigation.fgs.tools import AddStepsArguments

    engine = create_engine("sqlite://")
    meta = MetaData()
    for src in (
        t.projects,
        t.investigation_projects,
        t.investigation_goals,
        t.investigation_subgoals,
        t.investigation_facts,
        t.investigation_intents,
        t.investigation_intent_edges,
        t.investigation_intent_assets,
        t.investigation_planning_events,
    ):
        cols = []
        for col in src.columns:
            tname = type(col.type).__name__.upper()
            if col.primary_key and col.name == "pk_id":
                col_type = Integer()
            elif "JSON" in tname:
                col_type = JSON()
            elif "BOOL" in tname:
                col_type = Boolean()
            elif "DATETIME" in tname:
                col_type = DateTime()
            elif "INT" in tname:
                col_type = Integer()
            elif "TEXT" in tname:
                col_type = Text()
            else:
                col_type = String()
            cols.append(
                Column(
                    col.name,
                    col_type,
                    primary_key=col.primary_key,
                    nullable=True,
                    autoincrement=col.autoincrement if col.primary_key and col.name == "pk_id" else "auto",
                )
            )
        Table(src.name, meta, *cols)
    meta.create_all(engine)

    now = datetime.now(UTC)
    pid = "proj_" + "f" * 32
    parsed = AddStepsArguments.model_validate(
        {
            "steps": [
                {
                    "from_facts": ["origin"],
                    "title": "Test order IDOR in isolated context",
                    "description": "Replay Account A order as Account B.",
                    "requires_browser": False,
                    "browser_mode": "isolated_context",
                    "executor_role": "authz_logic",
                }
            ]
        }
    )
    with engine.begin() as conn:
        conn.execute(
            insert(t.projects).values(
                id=pid,
                namespace="default",
                project_type="dast",
                title="t",
                status="active",
                execution_seconds=0,
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=pid,
                phase="solving",
                active_goal_id="g001",
                origin_description="origin",
                frontier_revision=1,
                next_intent_no=1,
            )
        )
        conn.execute(
            insert(t.investigation_goals).values(
                id="g001",
                project_id=pid,
                description="goal",
                status="active",
                seed_facts_json=["origin"],
                proposed_by="user",
                created_at=now,
            )
        )
        created = fgs_graph.add_steps(
            conn,
            pid,
            "worker",
            [item.model_dump() for item in parsed.steps],
            created_by_run_id="r-decide",
        )
        assert len(created) == 1
        assert created[0]["browser_mode"] == "isolated_context"
        assert created[0]["executor_role"] == "authz_logic"
    engine.dispose()


def test_draft_run_preserves_identity_sessions_for_isolated_context_on_cold_cache_and_records_context(
    monkeypatch,
):
    from dispatcher_contracts import RuntimeSpec

    from cyber_agent.core.model_settings import SettingsView
    from cyber_agent.core.runs.client import DispatcherServerConfig
    from cyber_agent.scenarios.investigation import scenario as scenario_module
    from cyber_agent.scenarios.investigation import scenario_drafting
    from cyber_agent.scenarios.investigation.dast import adapter

    pid = "proj_" + "c" * 32
    owner_profile = "dast-project-browser"
    config = DispatcherServerConfig(base_url="", token="", callback_token="")
    scenario = adapter.DastScenario(object(), config)
    scenario.binding = adapter.DastBinding(None, browser_runtime_profile=owner_profile)
    monkeypatch.setattr(scenario_drafting, "stage_models", lambda *a, **kw: ["m1"])
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario, "project_limit", lambda conn: 4)
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "audit")
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.login_availability.expected_accounts",
        lambda conn, project_id: ["A", "B"],
    )
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.settings.load",
        lambda conn, project: {"operator_attended": False},
    )
    monkeypatch.setattr(
        policy,
        "project_identity_sites",
        lambda conn, project_id, site, accounts: [site],
    )
    conn = SimpleNamespace(scalar=lambda *a, **kw: "https://fixture.test/login")
    project = SimpleNamespace(
        id=pid,
        preferred_worker=None,
        elapsed_execution_seconds=lambda now: 0,
        capabilities=CAPABILITIES[ProjectType.DAST],
    )
    runtime = RuntimeSpec(
        kind=scenario.config.runtime_kind,
        profile=owner_profile,
        environment_key=f"cyber-agent/{pid}",
    )

    class _Admit:
        def __init__(self, services):
            self.browser_service_profiles = (
                None if services is None else frozenset(services)
            )

        def __call__(self, spec, selected=()):
            return True

    intent = {
        "id": "i001",
        "title": "Horizontal IDOR check",
        "description": "Compare Account A and Account B access to /api/orders/1",
        "browser_mode": "isolated_context",
        "sub_goal_id": "sg001",
    }
    state_enabled = {
        "active_goal_id": "g001",
        "frontier_revision": 1,
        "workspace_url": None,
        "runtime_spec_json": runtime.model_dump(mode="json"),
        "capability_flags_json": {"isolated_browser_contexts": True},
    }

    # Cold capacity cache (services=None) MUST preserve identity_sessions for isolated_context.
    draft_cold = scenario.draft_run(
        conn, project, state_enabled, [], EXECUTE, intent, admit=_Admit(None)
    )
    assert draft_cold.spec.execution.browser_access == "none"
    assert draft_cold.spec.execution.identity_sessions is not None
    assert draft_cold.spec.execution.identity_sessions.accounts == ["A", "B"]
    assert draft_cold.context["browser_mode"] == "isolated_context"
    assert draft_cold.context["executor_role"] == "authz_logic"
    assert draft_cold.context["sub_goal_id"] == "sg001"

    # Confirmed absent service profile drops identity_sessions cleanly.
    draft_absent = scenario.draft_run(
        conn, project, state_enabled, [], EXECUTE, intent, admit=_Admit(())
    )
    assert draft_absent.spec.execution.browser_access == "none"
    assert draft_absent.spec.execution.identity_sessions is None

    # Feature-flag rollback degrades isolated_context -> shared_project ("project").
    state_disabled = {
        **state_enabled,
        "capability_flags_json": {"isolated_browser_contexts": False},
    }
    draft_rollback = scenario.draft_run(
        conn,
        project,
        state_disabled,
        [],
        EXECUTE,
        intent,
        admit=_Admit((owner_profile,)),
    )
    assert draft_rollback.spec.execution.browser_access == "project"
    assert draft_rollback.context["browser_mode"] == "shared_project"


def test_observe_run_persists_remote_usage_and_scenario_budget_stops_dispatch(monkeypatch):
    from datetime import UTC, datetime

    from dispatcher_contracts import (
        AgentRunSpecV1,
        Run,
        RunStatus,
        RunUsage,
        canonical_sha256,
    )
    from sqlalchemy import (
        JSON,
        Column,
        DateTime,
        Integer,
        MetaData,
        String,
        Table,
        Text,
        create_engine,
        insert,
        select,
    )

    from cyber_agent.core.runs import repository as run_repo
    from cyber_agent.persistence import tables as t
    from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

    engine = create_engine("sqlite://")
    meta = MetaData()
    for src in (t.projects, t.project_runs):
        cols = []
        for col in src.columns:
            tname = type(col.type).__name__.upper()
            if col.primary_key and col.name == "pk_id":
                col_type = Integer()
            elif "JSON" in tname:
                col_type = JSON()
            elif "DATETIME" in tname:
                col_type = DateTime()
            elif "INT" in tname:
                col_type = Integer()
            elif "TEXT" in tname:
                col_type = Text()
            else:
                col_type = String()
            cols.append(Column(col.name, col_type, primary_key=col.primary_key, nullable=True))
        Table(src.name, meta, *cols)
    meta.create_all(engine)

    now = datetime.now(UTC)
    pid = "proj_" + "9" * 32
    spec = AgentRunSpecV1.create(
        run_id=f"{pid}/g1/execute/i1",
        correlation={
            "project_id": pid,
            "scenario": "dast",
            "work_item_id": "i1",
            "task_kind": "execute",
        },
        worker_profile="worker",
        runtime={"kind": "docker", "profile": "dast-local", "environment_key": f"cyber-agent/{pid}"},
        prompt="go",
        result_tools=[{"name": "finish_intent", "input_schema": {"type": "object"}}],
    )
    sha = canonical_sha256(spec)
    with engine.begin() as conn:
        conn.execute(
            insert(t.projects).values(
                id=pid,
                namespace="default",
                project_type="dast",
                title="t",
                status="active",
                execution_seconds=0,
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(t.project_runs).values(
                run_id=spec.run_id,
                project_id=pid,
                scenario="dast",
                work_ref="i1",
                task_kind="execute",
                worker_profile="worker",
                status="running",
                spec_json=spec.model_dump(mode="json"),
                spec_sha256=sha,
                context_json={"goal_id": "g1"},
                event_count=0,
                created_at=now,
                updated_at=now,
            )
        )
        local = run_repo.get_run(conn, spec.run_id)
        remote = Run(
            id=spec.run_id,
            client_id="c1",
            status=RunStatus.RUNNING,
            spec_sha256=sha,
            correlation=spec.correlation,
            worker_profile="worker",
            llm_model_id=None,
            event_count=4,
            usage=RunUsage(
                input_tokens=80_000,
                output_tokens=25_000,
                cache_read_tokens=5_000,
                cache_write_tokens=1_000,
            ),
            created_at=now,
            updated_at=now,
        )
        run_repo.observe_run(conn, local, remote)
        stored_ctx = conn.execute(
            select(t.project_runs.c.context_json).where(t.project_runs.c.run_id == spec.run_id)
        ).scalar_one()
        assert stored_ctx["usage"]["input_tokens"] == 80_000
        assert stored_ctx["usage"]["output_tokens"] == 25_000

    # InvestigationScenario.is_budget_exhausted consumes context["usage"] via scheduler.reconcile.
    scenario_inst = object.__new__(InvestigationScenario)
    project = SimpleNamespace(
        id=pid,
        status=ProjectStatus.ACTIVE,
        capabilities=CAPABILITIES[ProjectType.DAST],
        elapsed_execution_seconds=lambda _now: 10.0,
    )
    high_usage_run = _run("r-big", "i0", status="succeeded", access="none")
    high_usage_run.context["usage"] = {"input_tokens": 90_000, "output_tokens": 20_000}

    state_over = {
        "capability_flags_json": {"token_budget": True},
        "token_budget_limit": 100_000,
    }
    assert scenario_inst.is_budget_exhausted(None, project, state_over, [high_usage_run]) is True

    state_flag_off = {
        "capability_flags_json": {"token_budget": False},
        "token_budget_limit": 100_000,
    }
    assert scenario_inst.is_budget_exhausted(None, project, state_flag_off, [high_usage_run]) is False

    # Wire real is_budget_exhausted into scheduler.reconcile: halts new Execute, preserves Conclude!
    dispatched = _run_reconcile(
        monkeypatch,
        [
            _step("i0", browser_mode="none", claimed_run_id="r-big"),
            _step("i1", browser_mode="none"),
        ],
        history=[high_usage_run],
        capability_flags_json={"token_budget": True},
        state_overrides={"token_budget_limit": 100_000},
        budget_hook=scenario_inst.is_budget_exhausted,
    )
    assert dispatched == [(EXECUTE_CONCLUDE, "i0")]
    engine.dispose()
