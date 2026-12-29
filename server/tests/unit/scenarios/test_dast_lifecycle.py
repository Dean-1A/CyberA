"""DAST end-to-end lifecycle at the scenario layer (design §11 item 7).

The full LLM e2e (real dispatcher + worker + juice-shop) needs the operator
environment; this stitches the same acceptance chain with the real asset
machinery on sqlite: create -> observe -> seed peer -> decide tools -> test ->
report -> complete. What is mocked: repo aggregate bookkeeping, stage model
pools, findings summaries.
"""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    insert,
)

from cyber_agent.core.model_settings import SettingsView
from cyber_agent.core.projects.models import (
    Project,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import (
    browser_policy,
    findings,
    live_tools,
    scenario_drafting,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation.assets import (
    coverage_queries,
    intel,
    seed,
    service,
)
from cyber_agent.scenarios.investigation.dast import adapter

PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32


@pytest.fixture
def world(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_dast_entries,
        t.investigation_project_scopes,
    t.investigation_intercept_rules,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_asset_relations,
        t.investigation_intent_assets,
        t.investigation_fact_assets,
        t.investigation_facts,
        t.investigation_finding_assets,
        t.investigation_finding_facts,
        t.investigation_finding_context,
        t.investigation_finding_occurrences,
        t.security_findings,
    ):
        columns, constraints = [], []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        for constraint in source.constraints:
            if isinstance(constraint, UniqueConstraint) and len(constraint.columns) > 1:
                constraints.append(
                    UniqueConstraint(
                        *[column.name for column in constraint.columns],
                        name=constraint.name,
                    )
                )
        Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(engine)
    stub = SimpleNamespace(require_type=lambda expected: None)
    monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (stub, {}))
    with engine.begin() as conn:
        for project_id in (PROJECT_A, PROJECT_B):
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=project_id,
                    asset_realm="dast-shared",
                    phase="solving",
                    active_goal_id="g001",
                    asset_revision=0,
                )
            )
    return engine


def dast_project(project_id):
    return Project.model_construct(
        id=project_id, project_type=ProjectType.DAST, status="active"
    )


def worker_run(project_id, ref):
    return SimpleNamespace(
        run_id=f"run-{ref}",
        work_ref=f"intent-{ref}",
        task_kind="execute",
        context={"goal_id": "g001"},
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=None)),
    )


def binding():
    return adapter.DastBinding(None)


def scenario_for(engine):
    config = DispatcherServerConfig(base_url="", token="", callback_token="")
    return adapter.DastScenario(
        SimpleNamespace(transaction=engine.begin, connection=engine.connect), config
    )


def test_full_lifecycle_two_projects_shared_intel(world, monkeypatch):
    monkeypatch.setattr(repo, "create_fact", Mock(return_value={"id": "fact_seed"}))
    monkeypatch.setattr(seed, "set_status", Mock())  # aggregate status transitions are repo territory
    status = {"value": ProjectStatus.INITIALIZING}
    monkeypatch.setattr(
        repo, "scope", lambda conn, pid, **kw: (SimpleNamespace(status=status["value"]), {})
    )

    # 1) Project A: worker registers the entry surface with fingerprints.
    with world.begin() as conn:
        result = service.record_observations(
            conn,
            dast_project(PROJECT_A),
            worker_run(PROJECT_A, "a1"),
            1,
            {
                "observations": [
                    {
                        "client_ref": "entry",
                        "kind": "endpoint",
                        "target": "https://juice-shop.test/api/products",
                        "method": "GET",
                        "summary": "product list, no auth required",
                        "status_code": 200,
                        "technologies": ["Express", "Node.js"],
                        "resolved_ip": "10.0.0.9",
                    }
                ]
            },
        )
        endpoint_id = result["items"][0]["asset_id"]

        # 2) Project B: seeding pulls A's host subtree into B's view.
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=PROJECT_B,
                entry_url="https://juice-shop.test/",
                entry_host="juice-shop.test",
            )
        )
    b_binding = binding()
    b_binding.advance_project(
        SimpleNamespace(database=SimpleNamespace(transaction=world.begin)),
        SimpleNamespace(id=PROJECT_B, status=ProjectStatus.INITIALIZING, created_at=None),
    )
    with world.begin() as conn:
        seeded = coverage_queries.coverage(conn, PROJECT_B)
        assert seeded["total"] >= 3  # host + service + origin + endpoint
        assert seeded["imported_total"] >= 1
        assert seeded["tested"] == 0  # imports never count as tested (D3)

    # 3) B's Decide drafts with the full tool contract.
    scenario = scenario_for(world)
    monkeypatch.setattr(scenario_drafting, "stage_models", lambda *a, **kw: ["m1"])
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario, "project_limit", lambda conn: 2)
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "audit")
    project = SimpleNamespace(id=PROJECT_B, preferred_worker=None, elapsed_execution_seconds=lambda now: 0)
    pin = browser_policy.default_runtime(PROJECT_B, scenario.config)
    state = {"active_goal_id": "g001", "frontier_revision": 1, "workspace_url": None,
             "runtime_spec_json": pin.model_dump(mode="json")}
    draft = scenario.draft_run(None, project, state, [], "decide", None)
    decide_tools = {tool.name for tool in draft.spec.live_tools}
    assert {"get_graph", "get_node", "get_asset_context", "propose_completion"} <= decide_tools
    assert draft.spec.correlation.scenario == "dast"

    # 4) B's Execute registers its own contract; the tool view includes trace search.
    execute_tools = {
        spec["name"] for spec in live_tools.tool_specs("execute", binding())
    }
    assert {"record_observations", "report_finding"} <= execute_tools

    # 5) B verifies one imported asset: a Fact anchored to it turns it tested.
    with world.begin() as conn:
        conn.execute(
            insert(t.investigation_facts).values(
                id="fact_v1",
                project_id=PROJECT_B,
                claim="GET /api/products 未授权可访问并返回商品数据",
                    evidence="只观察到一次正常响应；无法判断服务端输入处理。",
                created_at=datetime.now(UTC),
            )
        )
        service.link_fact(conn, PROJECT_B, "fact_v1", [endpoint_id], [])
        coverage = coverage_queries.coverage(conn, PROJECT_B)
        assert coverage["tested"] == 1
        assert any(item["id"] == endpoint_id for item in coverage["untested_top"]) is False

        # 6) B sees A's observation as inherited intel on the shared endpoint.
        inherited = intel.intelligence(conn, PROJECT_B, endpoint_id)
        assert inherited["observations"][0]["source_project"] == PROJECT_A
        assert inherited["observations"][0]["inherited"] is True

    # 7) Preserve coverage and the existing critical/high completion floor.
    monkeypatch.setattr(repo, "rows", lambda *a: [])
    monkeypatch.setattr(adapter, "untested_target_assets", lambda *a: [])
    parsed = SimpleNamespace(from_facts=["origin", "fact_v1"], description="done")
    with world.begin() as conn:
        # Injection is one risk area of the coverage ledger; a gap never blocks.
        recorded = service.record_risk_coverage(
            conn, dast_project(PROJECT_B), worker_run(PROJECT_B, "b1"), 1,
            {"entries": [{
                "asset_id": endpoint_id, "risk_area": "injection",
                "outcome": "no_issue_found",
            }]},
        )
        assert recorded["risk_coverage"][0]["gap"] == "no_evidence"
    monkeypatch.setattr(repo, "validate_sources", lambda *a: None)
    monkeypatch.setattr(repo, "scope", lambda conn, pid: (None, {"active_goal_id": "g001"}))
    monkeypatch.setattr(
        findings, "summaries", lambda *a, **kw: {"total": 0, "items": []}
    )
    with world.begin() as conn:
        with pytest.raises(repo.SolvingConflict, match="finding"):
            binding().validate_completion(conn, dast_project(PROJECT_B), parsed)
        monkeypatch.setattr(
            findings, "summaries",
            lambda *a, **kw: {"total": 4, "items": [], "next_cursor": None},
        )
        monkeypatch.setattr(
            findings, "root_severity_counts", lambda *a, **k: {"critical": 1, "high": 3}
        )
        binding().validate_completion(conn, dast_project(PROJECT_B), parsed)
