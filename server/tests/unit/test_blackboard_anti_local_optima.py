"""Focused unit tests for P0 + P1 + P2 FGS Blackboard anti-local-optimum fixes."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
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
    event,
    insert,
    select,
    update,
)

from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import (
    budgeting,
    live_tools,
    primitives,
    runtime_telemetry,
    skeptic_verifier,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation.assets import (
    coverage_queries,
    history,
    risk_coverage,
    service,
)
from cyber_agent.scenarios.investigation.dast import adapter as dast_adapter
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs import (
    context as fgs_context,
)
from cyber_agent.scenarios.investigation.fgs import (
    graph as fgs_graph,
)
from cyber_agent.scenarios.investigation.fgs import (
    heat as fgs_heat,
)
from cyber_agent.scenarios.investigation.fgs import (
    pages as fgs_pages,
)
from cyber_agent.scenarios.investigation.fgs import (
    policy as fgs_policy,
)
from cyber_agent.scenarios.investigation.fgs import (
    scheduler as fgs_scheduler,
)
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
)
from cyber_agent.scenarios.investigation.fgs.tools import ResumeStepsArguments
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

PID = "proj_" + "e" * 32


@pytest.fixture
def db_conn():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def _register_collations(dbapi_conn, _rec):
        dbapi_conn.create_collation("ascii_bin", lambda a, b: (a > b) - (a < b))
        dbapi_conn.create_collation("utf8mb4_bin", lambda a, b: (a > b) - (a < b))

    tables_needed = [
        t.projects,
        t.project_runs,
        t.investigation_projects,
        t.investigation_goals,
        t.investigation_subgoals,
        t.investigation_facts,
        t.investigation_hints,
        t.investigation_intents,
        t.investigation_intent_edges,
        t.investigation_intent_assets,
        t.investigation_planning_events,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_asset_relations,
        t.investigation_fact_assets,
        t.investigation_fact_observations,
        t.investigation_dast_entries,
        t.investigation_project_scopes,
        t.investigation_intercept_rules,
        t.security_findings,
        t.investigation_finding_context,
        t.investigation_finding_occurrences,
        t.investigation_finding_facts,
        t.investigation_finding_assets,
        t.investigation_finding_traffic,
        t.investigation_digest_heads,
        t.investigation_digest_versions,
        t.investigation_tool_receipts,
        t.investigation_dast_identities,
        t.investigation_passive_signals,
        t.investigation_project_policies,
        t.investigation_harnesses,
        t.investigation_primitives,
        t.investigation_hypotheses,
        t.investigation_oob_probes,
        t.investigation_review_queue,
        t.investigation_project_outcomes,
        t.investigation_playbooks,
    ]
    sqlite_meta = MetaData()
    for src in tables_needed:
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
                    nullable=col.nullable,
                    server_default=col.server_default,
                    autoincrement=col.autoincrement
                    if col.primary_key and col.name == "pk_id"
                    else "auto",
                )
            )
        Table(src.name, sqlite_meta, *cols)
    sqlite_meta.create_all(engine)

    now = datetime.now(UTC)
    with engine.begin() as conn:
        conn.execute(
            insert(t.projects).values(
                id=PID,
                namespace="default",
                project_type="dast",
                title="Anti Local Optima",
                status="active",
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PID,
                phase="solving",
                active_goal_id="g001",
                origin_description="origin text",
                frontier_revision=1,
                asset_revision=0,
                next_goal_no=2,
                next_fact_no=1,
                next_intent_no=1,
                next_hint_no=1,
                next_subgoal_no=1,
                decide_quiet_mode=False,
                egress_pacing="off",
                operator_attended=False,
            )
        )
        conn.execute(
            insert(t.investigation_goals).values(
                id="g001",
                project_id=PID,
                description="Find vulnerabilities",
                status="active",
                seed_facts_json=["origin"],
                proposed_by="system",
                created_at=now,
            )
        )
        yield conn
    engine.dispose()


def _dast_project(pid=PID):
    return SimpleNamespace(
        id=pid,
        namespace="default",
        project_type=ProjectType.DAST,
        status=ProjectStatus.ACTIVE,
        capabilities=CAPABILITIES[ProjectType.DAST],
        require_capability=lambda cap: None,
        elapsed_execution_seconds=lambda now: 30.0,
    )


# ---------------------------------------------------------------------------
# P0-1: Yielded Step Re-Open Bug
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool_name", ["conclude_intent", "finish_intent"])
def test_yielded_step_finish_or_conclude_stays_closed(db_conn, monkeypatch, tool_name):
    conn = db_conn
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_intents).values(
            id="i001",
            project_id=PID,
            goal_id="g001",
            title="Test API",
            description="Test API auth",
            creator="pi",
            worker="pi",
            claimed_run_id=f"{PID}/g001/execute_conclude/i001",
            execution_json={"last_execution_run_id": f"{PID}/g001/execute/i001"},
            created_at=now,
        )
    )
    if tool_name == "finish_intent":
        conn.execute(
            insert(t.investigation_facts).values(
                id="f001",
                project_id=PID,
                claim="Verified auth check",
                evidence="HTTP 403",
                created_at=now,
            )
        )
        conn.execute(
            insert(t.investigation_intent_edges).values(
                project_id=PID,
                intent_id="i001",
                fact_id="f001",
                edge_role="product",
            )
        )

    yielded_parent = SimpleNamespace(
        run_id=f"{PID}/g001/execute/i001", status="yielded"
    )
    monkeypatch.setattr(scenario_module, "list_runs", lambda c, p: [yielded_parent])
    monkeypatch.setattr(
        repo,
        "advance_frontier",
        lambda c, p, **kw: None,
    )

    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = DastBinding()

    args = (
        {"fact_ids": ["f001"], "summary": "Completed after yield"}
        if tool_name == "finish_intent"
        else {"fact": {"claim": "Completed cleanly", "evidence": "HTTP 200"}}
    )
    conclude_run = SimpleNamespace(
        run_id=f"{PID}/g001/execute_conclude/i001",
        work_ref="i001",
        task_kind=EXECUTE_CONCLUDE,
        worker_profile="pi",
        context={"goal_id": "g001"},
        result=SimpleNamespace(tool_name=tool_name, arguments=args),
    )

    scenario.accept_result(conn, _dast_project(), conclude_run)

    step = repo.record(conn, repo.intents, PID, "i001")
    assert step["concluded_at"] is not None
    assert step["execution_json"]["awaiting_replan"] is False
    assert step["execution_json"]["outcome"] == "completed"
    assert step["execution_json"]["last_conclude_run_id"] == conclude_run.run_id


def test_yielded_step_save_checkpoint_leaves_step_open(db_conn, monkeypatch):
    conn = db_conn
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_intents).values(
            id="i001",
            project_id=PID,
            goal_id="g001",
            title="Test API",
            description="Test API auth",
            creator="pi",
            worker="pi",
            claimed_run_id=f"{PID}/g001/execute_conclude/i001",
            execution_json={"last_execution_run_id": f"{PID}/g001/execute/i001"},
            created_at=now,
        )
    )
    monkeypatch.setattr(repo, "advance_frontier", lambda c, p, **kw: None)
    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = DastBinding()

    conclude_run = SimpleNamespace(
        run_id=f"{PID}/g001/execute_conclude/i001",
        work_ref="i001",
        task_kind=EXECUTE_CONCLUDE,
        worker_profile="pi",
        context={"goal_id": "g001"},
        result=SimpleNamespace(
            tool_name="save_checkpoint",
            arguments={"summary": "halfway done", "artifact_paths": ["a.log"]},
        ),
    )
    scenario.accept_result(conn, _dast_project(), conclude_run)
    step = repo.record(conn, repo.intents, PID, "i001")
    assert step["concluded_at"] is None
    assert step["execution_json"]["awaiting_replan"] is True
    assert step["execution_json"]["outcome"] == "blocked"


# ---------------------------------------------------------------------------
# P0-2: resume_reason + fresh_session + control.ts steer prefix
# ---------------------------------------------------------------------------


def test_resume_steps_fresh_session_and_resume_reason_propagation(db_conn, monkeypatch):
    conn = db_conn
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_intents).values(
            id="i001",
            project_id=PID,
            goal_id="g001",
            title="Brute API",
            description="Probe endpoint",
            creator="pi",
            execution_json={
                "awaiting_replan": True,
                "last_execution_run_id": "run-exec-1",
                "checkpoint": "WAF blocked 100 turns",
                "segment": 0,
            },
            created_at=now,
        )
    )
    parent_run = SimpleNamespace(
        run_id="run-exec-1",
        work_ref="i001",
        status="yielded",
        context={"goal_id": "g001"},
    )
    monkeypatch.setattr(budgeting, "get_run", lambda c, rid: parent_run)
    monkeypatch.setattr(budgeting, "list_runs", lambda c, pid: [parent_run])

    # Default fresh_session=False keeps resume_from
    assert ResumeStepsArguments(intent_ids=["i001"], reason="pivot").fresh_session is False
    budgeting.resume(conn, PID, ["i001"], "continue existing session")
    exec_json = repo.record(conn, repo.intents, PID, "i001")["execution_json"]
    assert exec_json["resume_from"] == "run-exec-1"
    assert exec_json["resume_reason"] == "continue existing session"

    # Re-mark awaiting_replan and resume with fresh_session=True
    budgeting.set_execution(conn, PID, "i001", awaiting_replan=True)
    budgeting.resume(
        conn,
        PID,
        ["i001"],
        "abandon brute force and inspect JS bundle instead",
        fresh_session=True,
    )
    exec_json = repo.record(conn, repo.intents, PID, "i001")["execution_json"]
    assert exec_json["resume_from"] is None
    assert exec_json["resume_reason"] == "abandon brute force and inspect JS bundle instead"
    assert exec_json["segment"] == 2

    # step_summary & Execute prompt_context both surface resume_reason
    step_dict = {
        "id": "i001",
        "goal_id": "g001",
        "title": "Brute API",
        "description": "Probe endpoint",
        "from_facts": ["origin"],
        "produced": [],
        "execution": exec_json,
    }
    assert fgs_context.step_summary(step_dict, {"i001": step_dict})["resume_reason"] == (
        "abandon brute force and inspect JS bundle instead"
    )
    assert fgs_context.step_summary(step_dict, {"i001": step_dict}, brief=True)[
        "resume_reason"
    ] == "abandon brute force and inspect JS bundle instead"

    detail = {
        "project_id": PID,
        "origin": {"id": "origin", "description": "origin"},
        "goals": [{"id": "g001", "status": "active", "description": "goal"}],
        "subgoals": [],
        "intents": [step_dict],
        "facts": [],
        "hints": [],
    }
    exec_view = fgs_pages.prompt_context(
        detail, "g001", intent_id="i001", structured=True
    )
    assert exec_view["resume_reason"] == "abandon brute force and inspect JS bundle instead"
    assert "resume_reason" not in exec_view["step"]


def test_control_ts_softened_steer_prefix():
    control_ts = (
        Path(__file__).resolve().parents[3]
        / "dispatcher/src/agent_dispatcher/agents/pi/control.ts"
    )
    text = control_ts.read_text(encoding="utf-8")
    assert "规划器实时指引（请结合当前进展调整策略或及时止损）：" in text
    assert "不要另开方向" not in text


# ---------------------------------------------------------------------------
# P0-3: Branch Efficiency Wired in Production + Execute Gateway Telemetry
# ---------------------------------------------------------------------------


def test_decide_runtime_telemetry_fires_low_yield_and_execute_gets_gateway_blocks(
    db_conn, tmp_path, monkeypatch
):
    conn = db_conn
    now = datetime.now(UTC)

    # Record 1 observation for productive run r-good; 0 outputs for r-burn
    conn.execute(
        insert(t.investigation_asset_observations).values(
            id="obs-1",
            project_id=PID,
            asset_id="a1",
            run_id="r-good",
            attempt=1,
            intent_id="i002",
            source_kind="live_probe",
            summary="200 OK",
            attributes_json={},
            created_at=now,
        )
    )
    runs = [
        SimpleNamespace(
            run_id="r-decide",
            task_kind=DECIDE,
            work_ref="decide",
            status="succeeded",
            context={"goal_id": "g001"},
            turns=10,
        ),
        SimpleNamespace(
            run_id="r-burn",
            task_kind=EXECUTE,
            work_ref="i001",
            status="succeeded",
            context={
                "goal_id": "g001",
                "sub_goal_id": "sg001",
                "usage": {"input_tokens": 90_000, "output_tokens": 20_000},
            },
            turns=8,
        ),
        SimpleNamespace(
            run_id="r-good",
            task_kind=EXECUTE,
            work_ref="i002",
            status="succeeded",
            context={
                "goal_id": "g001",
                "sub_goal_id": "sg002",
                "usage": {"input_tokens": 20_000, "output_tokens": 5_000},
            },
            turns=8,
        ),
    ]

    # Seed gateway noise telemetry file
    telemetry_file = tmp_path / runtime_telemetry.TELEMETRY_FILE
    telemetry_file.write_text(
        json.dumps(
            {
                PID: {
                    "updated_at": 1700000000.0,
                    "prefixes": {
                        "api.target.test:443/v1/auth": {
                            "host": "api.target.test",
                            "path_prefix": "/v1/auth",
                            "requests": 20,
                            "status_429": 12,
                            "waf_blocks": 4,
                            "backoff_count": 16,
                            "block_rate": 0.8,
                        }
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(runtime_telemetry.traffic, "root", lambda: tmp_path)

    telemetry = InvestigationScenario._decide_runtime_telemetry(
        conn, _dast_project(), {}, runs
    )
    assert telemetry is not None
    assert "decide" not in telemetry["branch_efficiency"]
    assert telemetry["deprioritized_subgoals"] == ["sg001"]
    assert telemetry["deprioritized_branches"] == ["sg001"]
    assert telemetry["branch_efficiency"]["sg001"]["low_yield"] is True
    assert telemetry["branch_efficiency"]["sg002"]["low_yield"] is False
    assert any("sg001" in msg for msg in telemetry["advice"])

    # Execute receives compact gateway_telemetry.high_block_prefixes
    exec_extras = DastBinding().runtime_extras(conn, _dast_project(), {}, EXECUTE)
    assert len(exec_extras["gateway_telemetry"]["high_block_prefixes"]) == 1
    assert (
        exec_extras["gateway_telemetry"]["high_block_prefixes"][0]["prefix"]
        == "api.target.test:443/v1/auth"
    )


# ---------------------------------------------------------------------------
# P0-4: Ordering Bugs & Prompt Triplication
# ---------------------------------------------------------------------------


def test_asset_history_newest_first_and_digest_cards_newest_first(db_conn):
    conn = db_conn
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_project_assets).values(
            project_id=PID,
            asset_id="a1",
            scope_status="in_scope",
            role="observed",
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_intents).values(
            id="i001",
            project_id=PID,
            goal_id="g001",
            description="probe",
            creator="pi",
            created_at=now,
        )
    )
    for idx in range(1, 4):
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id=f"o{idx}",
                project_id=PID,
                asset_id="a1",
                run_id="r1",
                attempt=1,
                intent_id="i001",
                source_kind="live_probe",
                summary=f"obs-{idx}",
                attributes_json={"seq": idx},
                created_at=now + timedelta(seconds=idx),
            )
        )
    p1 = history.history(conn, PID, "g001", "a1", limit=2)
    assert [item["id"] for item in p1["items"]] == ["o3", "o2"]
    assert p1["next_cursor"] is not None
    p2 = history.history(
        conn, PID, "g001", "a1", limit=2, cursor=p1["next_cursor"], view_version=p1["view_version"]
    )
    assert [item["id"] for item in p2["items"]] == ["o1"]
    assert p2["next_cursor"] is None

    # Cold digest cards sort newest-first (step:i020 before step:i005)
    cards = [
        {"kind": "digest", "id": "step:i005"},
        {"kind": "digest", "id": "step:i020"},
        {"kind": "digest", "id": "step:i012"},
    ]
    assert [c["id"] for c in sorted(cards, key=fgs_pages.item_key)] == [
        "step:i020",
        "step:i012",
        "step:i005",
    ]


def test_decide_prompt_eliminates_triplication(db_conn, monkeypatch):
    conn = db_conn
    project = _dast_project()
    primitives.record_primitive(
        conn,
        PID,
        kind="capability_gadget",
        subtype="ssrf_sink",
        summary="SSRF on /fetch",
        project=project,
    )
    primitives.record_primitive(
        conn,
        PID,
        kind="domain_object_pool",
        subtype="internal_service",
        summary="Internal 10.0.0.8:8080",
        attributes={"host_port": "10.0.0.8:8080"},
        project=project,
    )
    from cyber_agent.scenarios.investigation import hypotheses

    hypotheses.create_hypothesis(
        conn,
        PID,
        "g001",
        title="SSRF to internal API",
        statement="Pivot from /fetch to 10.0.0.8:8080",
    )

    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = DastBinding()

    state = {
        "active_goal_id": "g001",
        "origin_description": "origin",
        "reason_checkpoint_revision": 0,
        "capability_flags_json": {
            "primitive_graph": True,
            "chain_matcher": True,
            "hypothesis_tree": True,
        },
    }
    ctx = scenario._prompt_context(conn, project, state, DECIDE, None, runs=())
    graph_json = json.loads(ctx["graph_yaml"].splitlines()[1])
    runtime_json = json.loads(ctx["runtime_context"])

    # Canonical copies live in <graph> preface
    assert graph_json["primitives"]["total"] == 2
    assert graph_json["chain_opportunities"]["total"] >= 1
    assert graph_json["hypotheses"]["counts"]["total"] == 1

    # Not duplicated inside <graph>.products
    products = graph_json.get("products") or {}
    assert "primitives" not in products
    assert "hypotheses" not in products

    # Not duplicated inside <runtime>
    assert "active_primitives" not in runtime_json
    assert "chain_opportunities" not in runtime_json
    assert "hypothesis_tree" not in runtime_json


# ---------------------------------------------------------------------------
# P0-5: Specialist role_context & True skeptic_verifier Isolation
# ---------------------------------------------------------------------------


def test_role_context_includes_disproofs_statement_object_pool_and_skeptic_isolation(
    db_conn, monkeypatch
):
    conn = db_conn
    now = datetime.now(UTC)
    project = _dast_project()

    # Seed declared scope, finding + context, and traffic evidence
    conn.execute(
        insert(t.investigation_project_scopes).values(
            project_id=PID,
            kind="domain_suffix",
            value="target.test",
            source="agent",
            created_at=now,
        )
    )
    conn.execute(
        insert(t.security_findings).values(
            id=7,
            project_id=PID,
            finding_key="k7",
            title="Cross-account order IDOR",
            threat_class="idor",
            severity="high",
            poe_level=3,
            verification_status="unverified",
            cwe_ids_json=["CWE-639"],
            risk_summary="Account B reads Account A order 1002",
            report="# Report",
            created_at=now,
            updated_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_finding_context).values(
            project_id=PID,
            finding_id=7,
            goal_id="g001",
            details_json={
                "mechanism": "GET /api/orders/1002 missing ownership check",
                "location": "/api/orders/1002",
                "reproduction_steps": ["1. Login as B", "2. GET /api/orders/1002"],
            },
        )
    )
    conn.execute(
        insert(t.investigation_finding_traffic).values(
            project_id=PID,
            finding_id=7,
            position=1,
            traffic_id="t_001",
            evidence_role="baseline",
            evidence_note="Account A baseline",
            run_id="r1",
            captured_at=1700000000,
            http_method="GET",
            url="https://target.test/api/orders/1002",
            http_status=200,
            content_type="application/json",
            request_head="GET /api/orders/1002 HTTP/1.1",
            request_sha256="0" * 64,
            request_bytes=0,
            response_head="HTTP/1.1 200 OK",
            response_sha256="0" * 64,
            response_bytes=0,
            created_at=now,
        )
    )

    # 1. authz_logic receives object_pool, hypothesis statement, and disproofs
    detail = {
        "primitives": [
            {
                "id": "p001",
                "kind": "domain_object_pool",
                "subtype": "order_id",
                "account_slot": "A",
                "asset_id": "a1",
                "status": "active",
                "summary": "Account A orders 1001, 1002",
                "attributes": {"ids": ["1001", "1002"]},
            }
        ],
        "hypotheses": [
            {
                "id": "hyp001",
                "title": "Order IDOR",
                "statement": "Account B can download Account A orders",
                "status": "testing",
                "confidence": 65,
                "primitive_ids": ["p001"],
                "disproofs": [
                    {
                        "method": "PUT /api/orders/1002",
                        "result": "403 Forbidden",
                        "fact_id": "f002",
                    }
                ],
            }
        ],
        "worker_asset_history": [{"asset_id": "a1"}],
    }
    authz_step = {
        "id": "i010",
        "title": "Verify IDOR across Account A and B",
        "description": "Test cross-account order access",
        "executor_role": "authz_logic",
    }
    role, _, role_slice = InvestigationScenario._execute_role_context(
        conn, project, detail, authz_step, {}
    )
    assert role == "authz_logic"
    assert len(role_slice["domain_object_pool"]) == 1
    assert role_slice["domain_object_pool"][0]["id"] == "p001"
    assert role_slice["hypotheses"][0]["statement"] == "Account B can download Account A orders"
    assert role_slice["hypotheses"][0]["disproofs"][0]["method"] == "PUT /api/orders/1002"

    # 2. skeptic_verifier populates finding_claim, poc, baseline_traffic, authorization_scope
    skeptic_step = {
        "id": "i011",
        "goal_id": "g001",
        "title": "Skeptic verify finding #7",
        "description": "Independently reproduce finding #7",
        "executor_role": "skeptic_verifier",
        "followup_finding_id": 7,
        "from_facts": ["origin"],
        "depends_on": ["i010"],
        "produced": [],
        "execution": {},
    }
    s_role, _, s_slice = InvestigationScenario._execute_role_context(
        conn, project, detail, skeptic_step, {}
    )
    assert s_role == "skeptic_verifier"
    assert s_slice["finding_claim"]["id"] == 7
    assert "missing ownership check" in s_slice["finding_claim"]["claim"]
    assert s_slice["poc"] == ["1. Login as B", "2. GET /api/orders/1002"]
    assert len(s_slice["baseline_traffic"]) == 1
    assert s_slice["baseline_traffic"][0]["traffic_id"] == "t_001"
    assert s_slice["authorization_scope"] == [
        {"kind": "domain_suffix", "value": "target.test"}
    ]

    # 3. skeptic_verifier working graph strips subgoal, pred_facts, sibling_brief,
    # predecessors, and worker_asset_history
    skeptic_step_with_sg = {
        **skeptic_step,
        "sub_goal_id": "sg001",
    }
    full_detail = {
        "project_id": PID,
        "active_goal_id": "g001",
        "origin": {"id": "origin", "description": "origin"},
        "goals": [{"id": "g001", "status": "active", "description": "goal"}],
        "subgoals": [
            {
                "id": "sg001",
                "goal_id": "g001",
                "description": "Prior investigation line",
                "summary": "Leaky prior reasoning summary",
                "status": "open",
                "evidence_facts": ["f_pred"],
            }
        ],
        "intents": [
            {
                "id": "i010",
                "goal_id": "g001",
                "sub_goal_id": "sg001",
                "title": "Prior step",
                "description": "Prior work",
                "concluded_at": now.isoformat(),
                "from_facts": ["origin"],
                "produced": ["f_pred"],
                "execution": {"outcome": "completed", "checkpoint": "found secret"},
            },
            skeptic_step_with_sg,
        ],
        "facts": [
            {
                "id": "f_pred",
                "claim": "Predecessor leaked conclusion",
                "evidence": "prior execute trace details",
            }
        ],
        "hints": [],
        "worker_asset_history": [{"asset_id": "a1", "facts": [], "observations": []}],
    }
    monkeypatch.setattr(repo, "detail", lambda c, p: full_detail)
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = DastBinding()
    ctx = scenario._prompt_context(
        conn,
        project,
        {"active_goal_id": "g001", "origin_description": "origin", "reason_checkpoint_revision": 0},
        EXECUTE,
        skeptic_step_with_sg,
        runs=(),
    )
    graph_json = json.loads(ctx["graph_yaml"].splitlines()[1])
    assert "subgoal" not in graph_json
    assert "sibling_brief" not in graph_json
    assert "predecessors" not in graph_json
    assert "worker_asset_history" not in graph_json
    assert all(f.get("id") != "f_pred" for f in graph_json.get("facts", []))
    assert graph_json.get("fact_count", 0) == 0

    # 4. skeptic_verifier live tool specs omit sibling, graph, asset-history,
    # primitive, and hypothesis tools, and expose submit_skeptic_verdict exclusively
    normal_tools = {s["name"] for s in live_tools.tool_specs(EXECUTE, DastBinding())}
    skeptic_tools = {
        s["name"]
        for s in live_tools.tool_specs(
            EXECUTE, DastBinding(), executor_role="skeptic_verifier"
        )
    }
    excluded = {
        "list_sibling_steps",
        "search_sibling_traces",
        "read_sibling_trace",
        "get_graph",
        "get_node",
        "get_asset_context",
        "list_primitives",
        "record_primitive",
        "update_primitive",
        "list_hypotheses",
        "upsert_hypothesis",
    }
    assert excluded <= normal_tools
    assert not (excluded & skeptic_tools)
    assert "submit_skeptic_verdict" not in normal_tools
    assert "submit_skeptic_verdict" in skeptic_tools
    dast_skeptic_specs = {
        s["name"] for s in DastBinding().live_tool_specs(EXECUTE, executor_role="skeptic_verifier")
    }
    assert not (
        {"list_primitives", "record_primitive", "update_primitive", "list_hypotheses", "upsert_hypothesis"}
        & dast_skeptic_specs
    )


# ---------------------------------------------------------------------------
# P1-6: Diversity & Aging Scheduler + Quiet Mode Blind Spots
# ---------------------------------------------------------------------------


def test_claimable_steps_aging_burn_penalty_and_subgoal_diversity(monkeypatch):
    monkeypatch.setattr(
        fgs_graph,
        "subgoal_rows",
        lambda *a, **kw: [
            {"id": "sg1", "status": "open"},
            {"id": "sg2", "status": "open"},
            {"id": "sg3", "status": "open"},
        ],
    )
    now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)

    def make_step(sid, priority, *, sg=None, waited_min=0):
        return {
            "id": sid,
            "priority": priority,
            "concluded_at": None,
            "claimed_run_id": None,
            "worker": None,
            "goal_id": "g001",
            "sub_goal_id": sg,
            "execution_json": None,
            "depends_on_json": None,
            "created_at": now - timedelta(minutes=waited_min),
        }

    # Aging: P4 waited 35 min (+3 cap -> eff 7) beats fresh P6 (eff 6)
    aged = make_step("i001", 4, waited_min=35)
    fresh = make_step("i002", 6, waited_min=0)
    ordered = fgs_graph.claimable_steps(
        None, "p", "g001", intent_rows=[fresh, aged], now=now
    )
    assert [s["id"] for s in ordered] == ["i001", "i002"]

    # Burn penalty: deprioritized sg1 P7 (-3 -> eff 4) loses to sg2 P5 (eff 5)
    burned = make_step("i003", 7, sg="sg1")
    healthy = make_step("i004", 5, sg="sg2")
    ordered = fgs_graph.claimable_steps(
        None,
        "p",
        "g001",
        intent_rows=[burned, healthy],
        deprioritized_subgoals=["sg1"],
        now=now,
    )
    assert [s["id"] for s in ordered] == ["i004", "i003"]

    # SubGoal diversity: sg1 already has 1 active sibling (-2 -> P6 eff 4), so sg2 P5 (eff 5) wins
    sg1_step = make_step("i005", 6, sg="sg1")
    sg2_step = make_step("i006", 5, sg="sg2")
    ordered = fgs_graph.claimable_steps(
        None,
        "p",
        "g001",
        intent_rows=[sg1_step, sg2_step],
        active_subgoal_counts={"sg1": 1},
        now=now,
    )
    assert [s["id"] for s in ordered] == ["i006", "i005"]


def test_scheduler_reconcile_spreads_parallel_execute_slots_across_subgoals(monkeypatch):
    now = utc_now()
    state = {
        "phase": "solving",
        "active_goal_id": "g001",
        "next_reason_at": None,
        "frontier_revision": 1,
        "reason_checkpoint_revision": 1,
        "decide_quiet_mode": False,
        "reason_goal_fingerprint": None,
        "capability_flags_json": {"isolated_browser_contexts": True},
    }
    intents = [
        {
            "id": "i001",
            "goal_id": "g001",
            "sub_goal_id": "sg1",
            "priority": 7,
            "concluded_at": None,
            "claimed_run_id": None,
            "worker": None,
            "execution_json": None,
            "depends_on_json": None,
            "requires_browser": False,
            "created_at": now,
        },
        {
            "id": "i002",
            "goal_id": "g001",
            "sub_goal_id": "sg1",
            "priority": 7,
            "concluded_at": None,
            "claimed_run_id": None,
            "worker": None,
            "execution_json": None,
            "depends_on_json": None,
            "requires_browser": False,
            "created_at": now,
        },
        {
            "id": "i003",
            "goal_id": "g001",
            "sub_goal_id": "sg2",
            "priority": 7,
            "concluded_at": None,
            "claimed_run_id": None,
            "worker": None,
            "execution_json": None,
            "depends_on_json": None,
            "requires_browser": False,
            "created_at": now,
        },
    ]
    project = _dast_project()

    def draft(conn, proj, st, runs, kind, intent, **kwargs):
        return SimpleNamespace(
            work_ref=intent["id"] if intent else None,
            context={},
            spec=SimpleNamespace(correlation=SimpleNamespace(task_kind=kind)),
        )

    scenario = SimpleNamespace(
        config=SimpleNamespace(max_scenario_attempts=3),
        enforce_project_limits=lambda *a, **kw: False,
        project_limit=lambda conn: 3,  # max_execute = 2
        draft_run=draft,
        claim_draft=lambda *a, **kw: None,
    )
    orig_rows = fgs_scheduler.repo.rows
    monkeypatch.setattr(fgs_scheduler.repo, "scope", lambda *a, **kw: (project, state))
    monkeypatch.setattr(
        fgs_scheduler.repo,
        "rows",
        lambda c, tbl, pid: intents if tbl is repo.intents else orig_rows(c, tbl, pid),
    )
    monkeypatch.setattr(fgs_scheduler, "list_runs", lambda *a, **kw: [])
    monkeypatch.setattr(
        fgs_scheduler,
        "load_settings",
        lambda conn: SimpleNamespace(
            agent_runtime=SimpleNamespace(min_reason_interval_seconds=15)
        ),
    )
    monkeypatch.setattr(
        fgs_graph,
        "subgoal_rows",
        lambda *a, **kw: [
            {"id": "sg1", "status": "open"},
            {"id": "sg2", "status": "open"},
        ],
    )

    drafts = fgs_scheduler.reconcile(scenario, None, project, capacity=3)
    picked = [d.work_ref for d in drafts if d.spec.correlation.task_kind == EXECUTE]
    # Slot 1 picks sg1 (i001); slot 2 diversifies to sg2 (i003) instead of stacking sg1 (i002)!
    assert picked == ["i001", "i003"]


def test_quiet_mode_wakes_on_chain_opportunity_blocked_step_and_idle_slot(
    db_conn, monkeypatch
):
    conn = db_conn
    now = utc_now()
    conn.execute(
        insert(t.investigation_subgoals).values(
            id="sg1",
            project_id=PID,
            goal_id="g001",
            description="SubGoal 1",
            status="open",
            evidence_facts_json=[],
            created_at=now,
            updated_at=now,
        )
    )
    repo.record_goal_fingerprint(conn, PID, "g001")
    fingerprint = conn.execute(
        select(t.investigation_projects.c.reason_goal_fingerprint).where(
            t.investigation_projects.c.project_id == PID
        )
    ).scalar_one()

    state = {
        "phase": "solving",
        "active_goal_id": "g001",
        "reason_checkpoint_revision": 1,
        "reason_goal_fingerprint": fingerprint,
    }
    last_reason = SimpleNamespace(
        status="succeeded",
        finished_at=now - timedelta(seconds=30),
        updated_at=now - timedelta(seconds=30),
    )

    assert "chain_opportunity" in fgs_policy.QUIET_WAKE_TRIGGERS

    # Baseline with full execute slots and routine fact -> skips
    conn.execute(
        insert(t.investigation_planning_events).values(
            project_id=PID,
            frontier_revision=2,
            source_kind="fact",
            source_id="f001",
            created_at=now,
        )
    )
    assert (
        fgs_scheduler.quiet_skip(
            conn, PID, state, last_reason, active_execute=2, max_execute=2, has_claimable_steps=False
        )
        is True
    )

    # 1. Under-filled execute pool with ONLY a routine fact event stays QUIET (no wake storm!)
    assert (
        fgs_scheduler.quiet_skip(
            conn, PID, state, last_reason, active_execute=1, max_execute=2, has_claimable_steps=False
        )
        is True
    )

    # Once a step event arrives (freeing a slot), under-filled pool with empty queue wakes Decide
    conn.execute(
        insert(t.investigation_planning_events).values(
            project_id=PID,
            frontier_revision=3,
            source_kind="step",
            source_id="i_done",
            created_at=now,
        )
    )
    assert (
        fgs_scheduler.quiet_skip(
            conn, PID, state, last_reason, active_execute=1, max_execute=2, has_claimable_steps=False
        )
        is False
    )
    # Idle execute slot WITH queued claimable steps still quiet-skips (scheduler fills slot)
    assert (
        fgs_scheduler.quiet_skip(
            conn, PID, state, last_reason, active_execute=1, max_execute=2, has_claimable_steps=True
        )
        is True
    )

    # 2. Pending step event for an awaiting_replan Step -> wakes Decide even when pool is full
    conn.execute(
        insert(t.investigation_planning_events).values(
            project_id=PID,
            frontier_revision=4,
            source_kind="step",
            source_id="i_blocked",
            created_at=now,
        )
    )
    intent_rows = [
        {
            "id": "i_blocked",
            "concluded_at": None,
            "execution_json": {"awaiting_replan": True},
        }
    ]
    assert (
        fgs_scheduler.quiet_skip(
            conn,
            PID,
            state,
            last_reason,
            active_execute=2,
            max_execute=2,
            intent_rows=intent_rows,
        )
        is False
    )

    # 3. chain_opportunity event -> wakes Decide even without blocked steps
    conn.execute(
        insert(t.investigation_planning_events).values(
            project_id=PID,
            frontier_revision=5,
            source_kind="chain_opportunity",
            source_id="opp-1",
            created_at=now,
        )
    )
    assert (
        fgs_scheduler.quiet_skip(
            conn, PID, state, last_reason, active_execute=2, max_execute=2, intent_rows=[]
        )
        is False
    )


# ---------------------------------------------------------------------------
# P1-7: Primitive Lifecycle & Heat Decay
# ---------------------------------------------------------------------------


def test_update_primitive_retires_and_releases_heat_pinning(db_conn):
    conn = db_conn
    project = _dast_project()
    rec = primitives.handle_primitive_tool(
        conn,
        PID,
        "record_primitive",
        {
            "kind": "capability_gadget",
            "subtype": "ssrf_sink",
            "summary": "SSRF on /fetch",
            "source_fact_id": "f001",
        },
        project=project,
    )
    pid = rec["primitive"]["id"]

    # Append verified_targets via update_primitive
    upd1 = primitives.handle_primitive_tool(
        conn,
        PID,
        "update_primitive",
        {"primitive_id": pid, "verified_targets": ["asset-1", "asset-2"]},
        project=project,
    )
    assert upd1["updated"] is True
    assert upd1["primitive"]["verified_targets"] == ["asset-1", "asset-2"]
    assert upd1["primitive"]["status"] == "active"

    detail = {
        "project_id": PID,
        "goals": [{"id": "g001", "status": "active", "description": "goal", "seed_facts": []}],
        "subgoals": [],
        "intents": [
            {
                "id": "i001",
                "goal_id": "g001",
                "title": "Old SSRF step",
                "description": "Found SSRF",
                "concluded_at": "done",
                "from_facts": ["origin"],
                "produced": ["f001"],
                "execution": {"outcome": "completed", "checkpoint": "found"},
            }
        ],
        "facts": [{"id": "f001", "claim": "SSRF found", "evidence": "req"}],
        "hints": [],
        "primitives": primitives.list_primitives(conn, PID, status="active"),
    }
    # While active, f001 and i001 are pinned hot
    hot_before = fgs_heat.heat_projection(detail, "g001")
    assert "f001" in hot_before["hot_facts"]
    assert "i001" in hot_before["hot_steps"]

    # Retire primitive -> invalidated
    upd2 = primitives.handle_primitive_tool(
        conn,
        PID,
        "update_primitive",
        {"primitive_id": pid, "status": "invalidated"},
        project=project,
    )
    assert upd2["primitive"]["status"] == "invalidated"

    # Active list is now empty -> heat projection releases f001 & i001 into cold card
    detail["primitives"] = primitives.list_primitives(conn, PID, status="active")
    hot_after = fgs_heat.heat_projection(detail, "g001")
    assert "f001" not in hot_after["hot_facts"]
    assert "i001" not in hot_after["hot_steps"]
    assert [c["branch_key"] for c in hot_after["cold_cards"]] == ["step:i001"]


# ---------------------------------------------------------------------------
# P1-8: Hypothesis Loop + Negative Knowledge + Review Queue + Coverage Gaps
# ---------------------------------------------------------------------------


def test_repeated_directions_active_for_unlinked_steps_even_with_hypotheses():
    steps = [
        {
            "id": f"i{n:03d}",
            "goal_id": "g001",
            "title": f"Probe admin endpoint {n}",
            "description": f"Probe admin {n}",
            "concluded_at": "done",
            "from_facts": ["origin"],
            "produced": [],
            "execution": {"outcome": "completed"},
        }
        for n in range(1, 5)
    ]
    hyps = [
        {
            "id": "hyp001",
            "title": "Unrelated hypothesis",
            "linked_step_ids": ["i099"],
        }
    ]
    # None of i001..i004 is linked to hyp001 -> repeated_directions STILL fires!
    hits = fgs_context.repeated_directions(
        steps, set(), hypotheses=hyps, hypothesis_tree_active=True
    )
    assert len(hits) == 1
    assert hits[0]["attempts"] == 4

    # Linking 2 of them drops unlinked count to 2 (< 3) -> suppressed for that direction
    hyps[0]["linked_step_ids"] = ["i001", "i002"]
    assert (
        fgs_context.repeated_directions(
            steps, set(), hypotheses=hyps, hypothesis_tree_active=True
        )
        == []
    )


def test_decide_preface_surfaces_review_queue_and_coverage_exposes_gap_items(
    db_conn, monkeypatch
):
    conn = db_conn
    now = datetime.now(UTC)
    project = _dast_project()

    # Create fact linked to finding #42 and withdraw it -> enqueues pending review item
    conn.execute(
        insert(t.investigation_facts).values(
            id="f001",
            project_id=PID,
            claim="Claimed vuln",
            evidence="ev",
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_finding_facts).values(
            project_id=PID, finding_id=42, fact_id="f001"
        )
    )
    repo.withdraw_facts(conn, PID, ["f001"], "retracted after retest")

    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = DastBinding()
    ctx = scenario._prompt_context(
        conn,
        project,
        {"active_goal_id": "g001", "origin_description": "origin", "reason_checkpoint_revision": 0},
        DECIDE,
        None,
        runs=(),
    )
    graph_json = json.loads(ctx["graph_yaml"].splitlines()[1])
    assert graph_json["review_queue"]["pending_count"] == 1
    assert graph_json["review_queue"]["items"][0]["target_kind"] == "finding"
    assert graph_json["review_queue"]["items"][0]["target_id"] == "42"

    # Risk coverage DECIDE_GAPS == 12 and coverage view includes gap_items
    assert risk_coverage.DECIDE_GAPS == 12
    conn.execute(
        insert(t.investigation_assets).values(
            id="a1",
            namespace="default",
            realm_id="r1",
            kind="endpoint",
            identity_digest="d1",
            identity_json={"host": "app.test"},
            label="GET /api/orders",
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_project_assets).values(
            project_id=PID,
            asset_id="a1",
            role="observed",
            scope_status="in_scope",
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    monkeypatch.setattr(service, "new_id", lambda *a: "obs_rc_1")
    service.record_risk_coverage(
        conn,
        project,
        SimpleNamespace(run_id="r1", work_ref="i001"),
        1,
        {
            "entries": [
                {
                    "asset_id": "a1",
                    "risk_area": "access_control",
                    "outcome": "needs_followup",
                    "reason": "Need dual-account check",
                }
            ]
        },
    )
    cov = coverage_queries.coverage(conn, PID, risk=True)
    assert cov["risk_coverage"]["gaps"] == 1
    assert cov["risk_coverage"]["gap_items"] == [
        {
            "asset_id": "a1",
            "risk_area": "access_control",
            "outcome": "needs_followup",
            "gap": "Need dual-account check",
        }
    ]


# ---------------------------------------------------------------------------
# P2-9: Deterministic Skeptic Gate on goal_met (enforce vs shadow)
# ---------------------------------------------------------------------------


def test_dast_validate_completion_checks_skeptic_verdicts_in_enforce_mode(
    db_conn, monkeypatch
):
    conn = db_conn
    now = datetime.now(UTC)
    project = _dast_project()

    # Create 1 critical + 3 high verified findings, each with 2 active facts
    for fid in range(1, 5):
        sev = "critical" if fid == 1 else "high"
        conn.execute(
            insert(t.security_findings).values(
                id=fid,
                project_id=PID,
                finding_key=f"k{fid}",
                title=f"Finding {fid}",
                threat_class="idor",
                severity=sev,
                poe_level=3,
                verification_status="verified",
                cwe_ids_json=["CWE-639"],
                risk_summary="summary",
                report="# report",
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(t.investigation_finding_context).values(
                project_id=PID,
                finding_id=fid,
                goal_id="g001",
                details_json={"skeptic_verification": {"status": "pending", "mode": "enforce"}},
            )
        )
        conn.execute(
            insert(t.investigation_finding_occurrences).values(
                project_id=PID,
                finding_id=fid,
                goal_id="g001",
                intent_id="i001",
                run_id="r1",
                attempt=1,
                report_ref=f"ref{fid}",
                payload_hash=f"h{fid}",
                payload_json={},
                created_at=now,
            )
        )
        for j in (1, 2):
            fact_id = f"f{fid}{j}"
            conn.execute(
                insert(t.investigation_facts).values(
                    id=fact_id,
                    project_id=PID,
                    claim=f"claim {fact_id}",
                    evidence=f"evidence {fact_id}",
                    created_at=now,
                )
            )
            conn.execute(
                insert(t.investigation_finding_facts).values(
                    project_id=PID, finding_id=fid, fact_id=fact_id
                )
            )

    binding = DastBinding()
    proposal = SimpleNamespace(from_facts=["origin", "f11"], description="done")

    # Default shadow mode allows goal_met unchanged
    assert binding.validate_completion(conn, project, proposal) == "goal_met"

    # Enable enforce mode -> pending skeptic verdicts block goal_met!
    conn.execute(
        update(t.investigation_projects)
        .where(t.investigation_projects.c.project_id == PID)
        .values(
            capability_flags_json={
                "skeptic_verifier": True,
                "skeptic_verifier_mode": "enforce",
            }
        )
    )
    with pytest.raises(repo.SolvingConflict, match="enforced skeptic verification blocks completion"):
        binding.validate_completion(conn, project, proposal)

    # Confirm all 4 verified findings -> goal_met succeeds even if an extra unverified
    # high finding also exists (pending checks apply only to countable verified findings)
    for fid in range(1, 5):
        skeptic_verifier.settle_skeptic_verdict(
            conn,
            PID,
            fid,
            skeptic_verifier.SkepticVerdict(passed=True, verdict="confirmed"),
        )
    conn.execute(
        insert(t.security_findings).values(
            id=5,
            project_id=PID,
            finding_key="k5",
            title="Extra unverified lead",
            threat_class="idor",
            severity="high",
            poe_level=1,
            verification_status="unverified",
            cwe_ids_json=["CWE-639"],
            risk_summary="needs more proof",
            report="# report",
            created_at=now,
            updated_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_finding_context).values(
            project_id=PID,
            finding_id=5,
            goal_id="g001",
            details_json={"skeptic_verification": {"status": "pending", "mode": "enforce"}},
        )
    )
    conn.execute(
        insert(t.investigation_finding_occurrences).values(
            project_id=PID,
            finding_id=5,
            goal_id="g001",
            intent_id="i001",
            run_id="r1",
            attempt=1,
            report_ref="ref5",
            payload_hash="h5",
            payload_json={},
            created_at=now,
        )
    )
    assert binding.validate_completion(conn, project, proposal) == "goal_met"

    # Rejecting finding #5 blocks BOTH goal_met and convergence exit until withdrawn!
    skeptic_verifier.settle_skeptic_verdict(
        conn,
        PID,
        5,
        skeptic_verifier.SkepticVerdict(
            passed=False,
            verdict="rejected",
            rejection_reason="nonexistent ID returned identical HTTP 200",
        ),
    )
    with pytest.raises(repo.SolvingConflict, match="enforced skeptic verification blocks completion"):
        binding.validate_completion(conn, project, proposal)

    # Even below the goal_met threshold (convergence path), rejected finding STILL blocks!
    conn.execute(
        update(t.security_findings)
        .where(t.security_findings.c.project_id == PID, t.security_findings.c.id.in_([2, 3, 4]))
        .values(verification_status="false_positive")
    )
    with pytest.raises(repo.SolvingConflict, match="enforced skeptic verification blocks completion"):
        binding.validate_completion(conn, project, proposal)

    # Withdrawing finding #5 as false_positive unblocks completion
    conn.execute(
        update(t.security_findings)
        .where(t.security_findings.c.project_id == PID, t.security_findings.c.id == 5)
        .values(verification_status="false_positive")
    )
    assert skeptic_verifier.unresolved_enforced_findings(conn, PID, "g001") == []


# ---------------------------------------------------------------------------
# P2-10: Convergence Diversity Check
# ---------------------------------------------------------------------------


def test_saturation_gaps_blocks_single_subgoal_tunnel_vision_when_unexplored_remains(
    db_conn,
):
    conn = db_conn
    t0 = datetime(2026, 1, 1, tzinfo=UTC)

    # Two SubGoals: sg001 and sg002 (sg002 still open!)
    conn.execute(
        insert(t.investigation_subgoals).values(
            id="sg001",
            project_id=PID,
            goal_id="g001",
            description="Auth",
            status="open",
            evidence_facts_json=[],
            created_at=t0,
            updated_at=t0,
        )
    )
    conn.execute(
        insert(t.investigation_subgoals).values(
            id="sg002",
            project_id=PID,
            goal_id="g001",
            description="Upload",
            status="open",
            evidence_facts_json=[],
            created_at=t0,
            updated_at=t0,
        )
    )
    # Last 3 concluded steps ALL belong to sg001
    for idx in range(1, 4):
        conn.execute(
            insert(t.investigation_intents).values(
                id=f"i00{idx}",
                project_id=PID,
                goal_id="g001",
                sub_goal_id="sg001",
                description=f"Step {idx}",
                creator="pi",
                created_at=t0 + timedelta(minutes=idx * 10),
                concluded_at=t0 + timedelta(minutes=idx * 10 + 5),
            )
        )

    # Blocked because sg002 is still open while all 3 recent steps were in sg001
    gaps = dast_adapter.saturation_gaps(conn, PID, "g001", 3)
    assert any("single SubGoal sg001" in g and "sg002" in g for g in gaps)

    # Close sg002 -> now no other open subgoals and no untested assets -> converges!
    conn.execute(
        update(t.investigation_subgoals)
        .where(t.investigation_subgoals.c.id == "sg002")
        .values(status="achieved")
    )
    assert dast_adapter.saturation_gaps(conn, PID, "g001", 3) == []

    # Add a needs_followup risk_coverage lead -> MUST NOT block convergence (risk_coverage
    # is purely informational so completed_with_unverified_gaps remains reachable!)
    conn.execute(
        insert(t.investigation_asset_observations).values(
            id="rc1",
            project_id=PID,
            asset_id="a_upload",
            run_id="r1",
            attempt=1,
            intent_id="i001",
            source_kind="agent_dimension_outcome",
            summary="needs followup",
            attributes_json={
                "source_kind": "agent_dimension_outcome",
                "risk_area": "file_upload",
                "outcome": "needs_followup",
                "reason": "untested MIME bypass",
            },
            created_at=t0,
        )
    )
    assert dast_adapter.saturation_gaps(conn, PID, "g001", 3) == []

    # Add an untested in-scope target asset -> DOES block single-subgoal convergence!
    conn.execute(
        insert(t.investigation_assets).values(
            id="a_untested",
            namespace="default",
            realm_id="r1",
            kind="endpoint",
            identity_digest="d_untested",
            identity_json={"host": "app.test"},
            label="POST /api/upload",
            created_at=t0 - timedelta(days=1),
        )
    )
    conn.execute(
        insert(t.investigation_project_assets).values(
            project_id=PID,
            asset_id="a_untested",
            role="observed",
            scope_status="in_scope",
            first_seen_at=t0 - timedelta(days=1),
            last_seen_at=t0 - timedelta(days=1),
        )
    )
    gaps_untested = dast_adapter.saturation_gaps(conn, PID, "g001", 3)
    assert any("single SubGoal sg001" in g and "untested in-scope target asset" in g for g in gaps_untested)

    # Diversify the window with a step in sg002 -> single-subgoal check no longer blocks
    conn.execute(
        insert(t.investigation_intents).values(
            id="i004",
            project_id=PID,
            goal_id="g001",
            sub_goal_id="sg002",
            description="Diverse step",
            creator="pi",
            created_at=t0 + timedelta(minutes=50),
            concluded_at=t0 + timedelta(minutes=55),
        )
    )
    assert dast_adapter.saturation_gaps(conn, PID, "g001", 3) == []


# ---------------------------------------------------------------------------
# Regression tests for follow-up hardening fixes (P0/P1/P2)
# ---------------------------------------------------------------------------


def test_submit_skeptic_verdict_live_tool_settles_enforce_mode_end_to_end(db_conn):
    conn = db_conn
    now = datetime.now(UTC)
    project = _dast_project()

    conn.execute(
        update(t.investigation_projects)
        .where(t.investigation_projects.c.project_id == PID)
        .values(
            capability_flags_json={
                "skeptic_verifier": True,
                "skeptic_verifier_mode": "enforce",
            }
        )
    )
    conn.execute(
        insert(t.security_findings).values(
            id=11,
            project_id=PID,
            finding_key="k11",
            title="Admin IDOR",
            threat_class="idor",
            severity="high",
            poe_level=3,
            verification_status="verified",
            cwe_ids_json=["CWE-639"],
            risk_summary="summary",
            report="# report",
            created_at=now,
            updated_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_finding_context).values(
            project_id=PID,
            finding_id=11,
            goal_id="g001",
            details_json={"skeptic_verification": {"status": "pending", "mode": "enforce"}},
        )
    )
    conn.execute(
        insert(t.investigation_finding_occurrences).values(
            project_id=PID,
            finding_id=11,
            goal_id="g001",
            intent_id="i001",
            run_id="r_orig",
            attempt=1,
            report_ref="ref11",
            payload_hash="h11",
            payload_json={},
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_intents).values(
            id="i_skep",
            project_id=PID,
            goal_id="g001",
            title="Verify finding #11",
            description="Independently reproduce finding #11",
            executor_role="skeptic_verifier",
            followup_finding_id=11,
            creator="pi",
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_intents).values(
            id="i_norm",
            project_id=PID,
            goal_id="g001",
            title="Normal probe",
            description="Normal endpoint test",
            executor_role="authz_logic",
            creator="pi",
            created_at=now,
        )
    )

    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = DastBinding()

    skeptic_run = SimpleNamespace(
        run_id="r_skep",
        work_ref="i_skep",
        task_kind=EXECUTE,
        context={"goal_id": "g001", "executor_role": "skeptic_verifier"},
    )
    normal_run = SimpleNamespace(
        run_id="r_norm",
        work_ref="i_norm",
        task_kind=EXECUTE,
        context={"goal_id": "g001", "executor_role": "authz_logic"},
    )

    # Non-skeptic role cannot invoke submit_skeptic_verdict
    with pytest.raises(repo.SolvingConflict, match="restricted to skeptic_verifier"):
        live_tools.execute(
            conn,
            project,
            normal_run,
            SimpleNamespace(
                tool_name="submit_skeptic_verdict",
                arguments={"finding_id": 11, "verdict": "confirmed"},
            ),
            scenario,
        )

    # Skeptic run cannot invoke excluded zero-history tools (defense-in-depth)
    with pytest.raises(repo.SolvingConflict, match="zero-history isolation"):
        live_tools.execute(
            conn,
            project,
            skeptic_run,
            SimpleNamespace(tool_name="get_graph", arguments={}),
            scenario,
        )

    # Scoped skeptic step cannot settle a different finding_id
    with pytest.raises(repo.SolvingConflict, match="scoped to Finding #11"):
        live_tools.execute(
            conn,
            project,
            skeptic_run,
            SimpleNamespace(
                tool_name="submit_skeptic_verdict",
                arguments={"finding_id": 99, "verdict": "confirmed"},
            ),
            scenario,
        )

    # Rejected verdict requires rejection_reason
    with pytest.raises(ValueError, match="rejection_reason"):
        live_tools.execute(
            conn,
            project,
            skeptic_run,
            SimpleNamespace(
                tool_name="submit_skeptic_verdict",
                arguments={"verdict": "rejected"},
            ),
            scenario,
        )

    # Settle rejected verdict -> downgrades to unverified, blocks finding, enqueues review item
    rej = live_tools.execute(
        conn,
        project,
        skeptic_run,
        SimpleNamespace(
            tool_name="submit_skeptic_verdict",
            arguments={
                "verdict": "rejected",
                "rejection_reason": "HTTP 200 soft-deny body returned",
                "checks_run": [{"probe": "soft_deny_check", "passed": False}],
            },
        ),
        scenario,
    )
    assert rej["saved"] is True
    assert rej["action"] == "blocked"
    assert rej["verification_status"] == "unverified"
    assert rej["review_queue_id"] is not None
    unresolved = skeptic_verifier.unresolved_enforced_findings(conn, PID, "g001")
    assert len(unresolved) == 1 and unresolved[0]["state"] == "rejected"

    # Settle confirmed verdict (defaulting finding_id from followup_finding_id) -> unblocks
    conf = live_tools.execute(
        conn,
        project,
        skeptic_run,
        SimpleNamespace(
            tool_name="submit_skeptic_verdict",
            arguments={
                "verdict": "confirmed",
                "checks_run": [{"probe": "nonexistent_id_probe", "passed": True}],
            },
        ),
        scenario,
    )
    assert conf["saved"] is True
    assert conf["action"] == "verified"
    assert conf["machine_reproduced"] is True
    assert skeptic_verifier.unresolved_enforced_findings(conn, PID, "g001") == []


def test_load_run_output_counts_index_scoping_no_double_count_facts_and_inflight(db_conn):
    conn = db_conn
    now = datetime.now(UTC)

    # Seed receipts, primitives (linked via source_fact_id), active & withdrawn facts
    conn.execute(
        insert(t.investigation_facts).values(
            id="f_prim",
            project_id=PID,
            claim="Found SSRF gadget",
            evidence="ev",
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_facts).values(
            id="f_active",
            project_id=PID,
            claim="Confirmed auth boundary",
            evidence="ev",
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_facts).values(
            id="f_withdrawn",
            project_id=PID,
            claim="Retracted claim",
            evidence="ev",
            created_at=now,
            withdrawn_at=now,
            withdrawn_reason="wrong",
        )
    )
    conn.execute(
        insert(t.investigation_intent_edges).values(
            project_id=PID, intent_id="i_prim", fact_id="f_prim", edge_role="product"
        )
    )
    conn.execute(
        insert(t.investigation_intent_edges).values(
            project_id=PID, intent_id="i_fact_only", fact_id="f_active", edge_role="product"
        )
    )
    conn.execute(
        insert(t.investigation_intent_edges).values(
            project_id=PID, intent_id="i_withdrawn", fact_id="f_withdrawn", edge_role="product"
        )
    )
    conn.execute(
        insert(t.investigation_primitives).values(
            id="p001",
            project_id=PID,
            kind="capability_gadget",
            subtype="ssrf_sink",
            source_fact_id="f_prim",
            fingerprint="fp1",
            summary="SSRF",
            attributes_json={},
            verified_targets_json=[],
            status="active",
            created_at=now,
            updated_at=now,
        )
    )
    # Receipt on EXECUTE run r_exec1 for record_primitive (same step i_prim also has r_conc1)
    conn.execute(
        insert(t.investigation_tool_receipts).values(
            project_id=PID,
            run_id="r_exec1",
            attempt=1,
            tool_call_id="tc1",
            tool_name="record_primitive",
            payload_hash="ph1",
            value_json={},
            created_at=now,
        )
    )
    # Receipt on i_withdrawn for record_fact that was later withdrawn
    conn.execute(
        insert(t.investigation_tool_receipts).values(
            project_id=PID,
            run_id="r_withdrawn",
            attempt=1,
            tool_call_id="tc2",
            tool_name="record_fact",
            payload_hash="ph2",
            value_json={},
            created_at=now,
        )
    )

    runs = [
        SimpleNamespace(
            run_id="r_exec1",
            task_kind=EXECUTE,
            work_ref="i_prim",
            status="yielded",
            context={"sub_goal_id": "sg_prim"},
            turns=4,
        ),
        SimpleNamespace(
            run_id="r_conc1",
            task_kind=EXECUTE_CONCLUDE,
            work_ref="i_prim",
            status="succeeded",
            context={"sub_goal_id": "sg_prim"},
            turns=1,
        ),
        SimpleNamespace(
            run_id="r_fact_only",
            task_kind=EXECUTE,
            work_ref="i_fact_only",
            status="succeeded",
            context={"sub_goal_id": "sg_fact_only"},
            turns=8,
        ),
        SimpleNamespace(
            run_id="r_withdrawn",
            task_kind=EXECUTE,
            work_ref="i_withdrawn",
            status="succeeded",
            context={"sub_goal_id": "sg_withdrawn"},
            turns=8,
        ),
        SimpleNamespace(
            run_id="r_inflight",
            task_kind=EXECUTE,
            work_ref="i_inflight",
            status="running",
            context={
                "sub_goal_id": "sg_inflight",
                "usage": {"input_tokens": 150_000, "output_tokens": 10_000},
            },
            turns=10,
        ),
        SimpleNamespace(
            run_id="r_events_only",
            task_kind=EXECUTE,
            work_ref="i_events_only",
            status="succeeded",
            context={"sub_goal_id": "sg_events_only"},
            event_count=25,
        ),
    ]

    executed_sql: list[str] = []

    def _capture_sql(_conn, _cursor, statement, _params, _ctx, _execmany):
        executed_sql.append(statement)

    event.listen(conn.engine, "before_cursor_execute", _capture_sql)
    try:
        obs_by_run, prims_by_run, finds_by_run, facts_by_run = (
            runtime_telemetry.load_run_output_counts(conn, PID, runs)
        )
    finally:
        event.remove(conn.engine, "before_cursor_execute", _capture_sql)

    # Verify MySQL leftmost index (run_id IN (...)) is used on receipts & occurrences
    receipt_sql = [s for s in executed_sql if "investigation_tool_receipts" in s]
    occ_sql = [s for s in executed_sql if "investigation_finding_occurrences" in s]
    assert receipt_sql and "run_id IN" in receipt_sql[0]
    assert occ_sql and "run_id IN" in occ_sql[0]

    # Primitive recorded on r_exec1 is NOT double-counted onto r_conc1
    assert prims_by_run.get("r_exec1", 0) + prims_by_run.get("r_conc1", 0) == 1
    # Active product fact on i_fact_only is counted; withdrawn fact on i_withdrawn is 0
    assert facts_by_run.get("r_fact_only", 0) == 1
    assert facts_by_run.get("r_withdrawn", 0) == 0

    eff = runtime_telemetry.compute_branch_efficiency(
        runs,
        observations_by_run=obs_by_run,
        primitives_by_run=prims_by_run,
        findings_by_run=finds_by_run,
        facts_by_run=facts_by_run,
    )
    # Fact-producing branch is NOT flagged low_yield
    assert eff["branches"]["sg_fact_only"]["facts"] == 1
    assert eff["branches"]["sg_fact_only"]["low_yield"] is False
    # Withdrawn-only branch with 8 turns IS flagged low_yield
    assert eff["branches"]["sg_withdrawn"]["low_yield"] is True
    # In-flight running run is NOT flagged low_yield
    assert eff["branches"]["sg_inflight"]["low_yield"] is False
    assert "sg_inflight" not in eff["deprioritized_branches"]
    # Missing turns_completed with high event_count is NOT flagged low_yield
    assert eff["branches"]["sg_events_only"]["turns"] == 0
    assert eff["branches"]["sg_events_only"]["low_yield"] is False
    # Primitive branch has exact count 1 (no double-count)
    assert eff["branches"]["sg_prim"]["primitives"] == 1


def test_scheduler_skips_load_run_output_counts_when_fewer_than_two_claimable_steps(
    monkeypatch,
):
    now = utc_now()
    state = {
        "phase": "solving",
        "active_goal_id": "g001",
        "next_reason_at": None,
        "frontier_revision": 1,
        "reason_checkpoint_revision": 1,
        "decide_quiet_mode": False,
        "reason_goal_fingerprint": None,
        "capability_flags_json": {"isolated_browser_contexts": True},
    }
    project = _dast_project()
    prior_run = SimpleNamespace(
        run_id="r0",
        task_kind=EXECUTE,
        work_ref="i000",
        status="succeeded",
        context={"goal_id": "g001", "sub_goal_id": "sg1"},
        llm_model_id="m1",
        spec=SimpleNamespace(resume_session_from=None, llm_model_id="m1"),
        finished_at=now,
        updated_at=now,
    )

    def make_intent(sid):
        return {
            "id": sid,
            "goal_id": "g001",
            "sub_goal_id": "sg1",
            "priority": 5,
            "concluded_at": None,
            "claimed_run_id": None,
            "worker": None,
            "execution_json": None,
            "depends_on_json": None,
            "requires_browser": False,
            "created_at": now,
        }

    calls = {"count": 0}

    def fake_load(*a, **kw):
        calls["count"] += 1
        return {}, {}, {}, {}

    def draft(conn, proj, st, runs, kind, intent, **kwargs):
        return SimpleNamespace(
            work_ref=intent["id"] if intent else None,
            context={},
            spec=SimpleNamespace(correlation=SimpleNamespace(task_kind=kind)),
        )

    scenario = SimpleNamespace(
        config=SimpleNamespace(max_scenario_attempts=3),
        enforce_project_limits=lambda *a, **kw: False,
        project_limit=lambda conn: 3,
        draft_run=draft,
        claim_draft=lambda *a, **kw: None,
    )
    monkeypatch.setattr(fgs_scheduler.repo, "scope", lambda *a, **kw: (project, state))
    monkeypatch.setattr(fgs_scheduler, "list_runs", lambda *a, **kw: [prior_run])
    monkeypatch.setattr(fgs_scheduler, "quota_failed", lambda r: False)
    monkeypatch.setattr(
        fgs_scheduler,
        "load_settings",
        lambda conn: SimpleNamespace(
            agent_runtime=SimpleNamespace(min_reason_interval_seconds=15)
        ),
    )
    monkeypatch.setattr(
        fgs_graph, "subgoal_rows", lambda *a, **kw: [{"id": "sg1", "status": "open"}]
    )
    monkeypatch.setattr(runtime_telemetry, "load_run_output_counts", fake_load)

    # 1 claimable step -> load_run_output_counts MUST NOT be called
    monkeypatch.setattr(fgs_scheduler.repo, "rows", lambda *a, **kw: [make_intent("i001")])
    fgs_scheduler.reconcile(scenario, None, project, capacity=3)
    assert calls["count"] == 0

    # 2 claimable steps -> load_run_output_counts IS called once to rank them
    monkeypatch.setattr(
        fgs_scheduler.repo,
        "rows",
        lambda *a, **kw: [make_intent("i001"), make_intent("i002")],
    )
    fgs_scheduler.reconcile(scenario, None, project, capacity=3)
    assert calls["count"] == 1


def test_quiet_mode_caps_effective_slots_by_capacity_and_respects_browser_busy(
    db_conn, monkeypatch
):
    conn = db_conn
    now = utc_now()
    conn.execute(
        insert(t.investigation_subgoals).values(
            id="sg1",
            project_id=PID,
            goal_id="g001",
            description="SubGoal 1",
            status="open",
            evidence_facts_json=[],
            created_at=now,
            updated_at=now,
        )
    )
    repo.record_goal_fingerprint(conn, PID, "g001")
    fingerprint = conn.execute(
        select(t.investigation_projects.c.reason_goal_fingerprint).where(
            t.investigation_projects.c.project_id == PID
        )
    ).scalar_one()
    conn.execute(
        insert(t.investigation_planning_events).values(
            project_id=PID,
            frontier_revision=2,
            source_kind="step",
            source_id="i_done",
            created_at=now,
        )
    )

    state = {
        "phase": "solving",
        "active_goal_id": "g001",
        "next_reason_at": None,
        "frontier_revision": 2,
        "reason_checkpoint_revision": 1,
        "decide_quiet_mode": True,
        "reason_goal_fingerprint": fingerprint,
        "capability_flags_json": {"isolated_browser_contexts": False},
    }
    project = _dast_project()

    decide_run = SimpleNamespace(
        run_id="r_dec",
        task_kind=DECIDE,
        work_ref=None,
        status="succeeded",
        context={"goal_id": "g001"},
        llm_model_id="m1",
        spec=SimpleNamespace(
            resume_session_from=None,
            llm_model_id="m1",
            execution=SimpleNamespace(browser_access=None),
        ),
        finished_at=now - timedelta(seconds=30),
        updated_at=now - timedelta(seconds=30),
    )
    browser_run = SimpleNamespace(
        run_id="r_b1",
        task_kind=EXECUTE,
        work_ref="i_b1",
        status="running",
        context={"goal_id": "g001"},
        llm_model_id="m1",
        spec=SimpleNamespace(
            resume_session_from=None,
            llm_model_id="m1",
            execution=SimpleNamespace(browser_access="project"),
        ),
        finished_at=None,
        updated_at=now,
    )
    intents = [
        {
            "id": "i_b1",
            "goal_id": "g001",
            "concluded_at": None,
            "claimed_run_id": "r_b1",
            "worker": "pi",
            "requires_browser": True,
            "browser_mode": "shared_project",
            "execution_json": {},
            "depends_on_json": None,
            "created_at": now,
        },
        {
            "id": "i_b2",
            "goal_id": "g001",
            "concluded_at": None,
            "claimed_run_id": None,
            "worker": None,
            "requires_browser": True,
            "browser_mode": "shared_project",
            "priority": 5,
            "execution_json": {},
            "depends_on_json": None,
            "created_at": now,
        },
    ]

    def draft(conn, proj, st, runs, kind, intent, **kwargs):
        return SimpleNamespace(
            kind=kind,
            work_ref=intent["id"] if intent else None,
            context={},
            spec=SimpleNamespace(correlation=SimpleNamespace(task_kind=kind)),
        )

    scenario = SimpleNamespace(
        config=SimpleNamespace(max_scenario_attempts=3),
        enforce_project_limits=lambda *a, **kw: False,
        project_limit=lambda conn: 4,  # max_execute = 3
        draft_run=draft,
        claim_draft=lambda *a, **kw: None,
    )
    orig_rows = fgs_scheduler.repo.rows
    monkeypatch.setattr(fgs_scheduler.repo, "scope", lambda *a, **kw: (project, state))
    monkeypatch.setattr(
        fgs_scheduler.repo,
        "rows",
        lambda c, tbl, pid: intents if tbl is repo.intents else orig_rows(c, tbl, pid),
    )
    monkeypatch.setattr(fgs_scheduler, "list_runs", lambda *a, **kw: [decide_run, browser_run])
    monkeypatch.setattr(fgs_scheduler, "quota_failed", lambda r: False)
    monkeypatch.setattr(
        fgs_scheduler,
        "load_settings",
        lambda conn: SimpleNamespace(
            agent_runtime=SimpleNamespace(min_reason_interval_seconds=15)
        ),
    )

    # 1. With capacity=0 (new_slots=0), effective_max_execute == active_execute (1),
    # so Decide is NOT woken despite active_execute < max_execute and a step event.
    drafts_no_cap = fgs_scheduler.reconcile(scenario, conn, project, capacity=0)
    assert [d for d in drafts_no_cap if d.kind == DECIDE] == []

    # 2. With capacity=2, the only queued step i_b2 needs shared_project browser while
    # browser_busy is True -> has_claimable_steps is False -> step event wakes Decide!
    drafts_browser_blocked = fgs_scheduler.reconcile(scenario, conn, project, capacity=2)
    assert len([d for d in drafts_browser_blocked if d.kind == DECIDE]) == 1


@pytest.mark.parametrize("tool_name", ["conclude_intent", "finish_intent"])
def test_planner_stop_yield_keeps_checkpoint_and_blocks_depends_on_children(
    db_conn, monkeypatch, tool_name
):
    conn = db_conn
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_intents).values(
            id="i001",
            project_id=PID,
            goal_id="g001",
            title="Stopped step",
            description="Long running probe",
            creator="pi",
            worker="pi",
            claimed_run_id=f"{PID}/g001/execute_conclude/i001",
            execution_json={"last_execution_run_id": f"{PID}/g001/execute/i001"},
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_intents).values(
            id="i002",
            project_id=PID,
            goal_id="g001",
            title="Dependent child",
            description="Depends on i001",
            depends_on_json=["i001"],
            creator="pi",
            created_at=now,
        )
    )
    if tool_name == "finish_intent":
        conn.execute(
            insert(t.investigation_facts).values(
                id="f001",
                project_id=PID,
                claim="Partial finding",
                evidence="HTTP 200",
                created_at=now,
            )
        )
        conn.execute(
            insert(t.investigation_intent_edges).values(
                project_id=PID,
                intent_id="i001",
                fact_id="f001",
                edge_role="product",
            )
        )

    stopped_parent = SimpleNamespace(
        run_id=f"{PID}/g001/execute/i001",
        status="yielded",
        context={"budget": {"yield_reason": "planner_stop", "turns_completed": 3}},
    )
    monkeypatch.setattr(scenario_module, "list_runs", lambda c, p: [stopped_parent])
    monkeypatch.setattr(repo, "advance_frontier", lambda c, p, **kw: None)

    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = DastBinding()

    args = (
        {"fact_ids": ["f001"], "summary": "Stopped mid-way by Decide"}
        if tool_name == "finish_intent"
        else {"fact": {"claim": "Partial fact before stop", "evidence": "HTTP 200"}}
    )
    conclude_run = SimpleNamespace(
        run_id=f"{PID}/g001/execute_conclude/i001",
        work_ref="i001",
        task_kind=EXECUTE_CONCLUDE,
        worker_profile="pi",
        context={"goal_id": "g001"},
        spec=SimpleNamespace(resume_session_from=stopped_parent.run_id),
        result=SimpleNamespace(tool_name=tool_name, arguments=args),
    )

    scenario.accept_result(conn, _dast_project(), conclude_run)

    step = repo.record(conn, repo.intents, PID, "i001")
    assert step["concluded_at"] is None
    assert step["execution_json"]["awaiting_replan"] is True
    assert step["execution_json"]["outcome"] == "planner_stop"
    # Dependent child i002 remains blocked because i001 was NOT completed!
    claimable = fgs_graph.claimable_steps(conn, PID, "g001")
    assert [s["id"] for s in claimable] == []
    # For conclude_intent, the submitted Fact was still preserved as a product of i001
    if tool_name == "conclude_intent":
        prod_edges = [
            e
            for e in repo.rows(conn, repo.edges, PID)
            if e["intent_id"] == "i001" and e["edge_role"] == "product"
        ]
        assert len(prod_edges) == 1


def test_role_context_harnesses_review_queue_resume_and_primitive_invalidation(
    db_conn, monkeypatch
):
    conn = db_conn
    now = datetime.now(UTC)
    project = _dast_project()

    # 1. role_context.harnesses includes script_path and entrypoint from self_test_json
    conn.execute(
        insert(t.investigation_harnesses).values(
            id="h_1",
            project_id=PID,
            name="hmac_signer",
            harness_kind="signing",
            version=1,
            script_path=f"{PID}/hmac_signer/v1/sign.py",
            script_sha256="a" * 64,
            self_test_status="passed",
            self_test_json={"entrypoint": "sign_request", "passed": True},
            metadata_json={},
            created_at=now,
            updated_at=now,
        )
    )
    _, _, role_slice = InvestigationScenario._execute_role_context(
        conn,
        project,
        {"primitives": [], "hypotheses": [], "worker_asset_history": []},
        {"id": "i001", "title": "Test signature", "description": "Sign request", "executor_role": "injection_protocol"},
        {"harness_kit": True},
    )
    assert role_slice["signing_harnesses"] == [
        {
            "id": "h_1",
            "name": "hmac_signer",
            "harness_kind": "signing",
            "version": 1,
            "script_path": f"{PID}/hmac_signer/v1/sign.py",
            "entrypoint": "sign_request",
        }
    ]

    # 2. _pending_review_queue returns newest 8 items in newest-first order
    for idx in range(1, 11):
        conn.execute(
            insert(t.investigation_review_queue).values(
                id=f"rev_{idx:02d}",
                project_id=PID,
                target_kind="finding",
                target_id=str(idx),
                trigger_kind="fact_withdrawn",
                reason=f"reason {idx}",
                status="pending",
                dedup_key=f"dk_{idx:02d}",
                created_at=now + timedelta(seconds=idx),
                updated_at=now + timedelta(seconds=idx),
            )
        )
    rq = InvestigationScenario._pending_review_queue(conn, PID)
    assert rq["pending_count"] == 10
    assert [item["id"] for item in rq["items"]] == [
        "rev_10",
        "rev_09",
        "rev_08",
        "rev_07",
        "rev_06",
        "rev_05",
        "rev_04",
        "rev_03",
    ]

    # 3. budgeting.resume() clears stale blocked=False and outcome=None
    conn.execute(
        insert(t.investigation_intents).values(
            id="i_res",
            project_id=PID,
            goal_id="g001",
            title="Blocked step",
            description="Retry later",
            creator="pi",
            execution_json={
                "awaiting_replan": True,
                "blocked": True,
                "outcome": "blocked",
                "last_execution_run_id": "run_prev",
                "segment": 0,
            },
            created_at=now,
        )
    )
    prev_run = SimpleNamespace(
        run_id="run_prev", work_ref="i_res", status="yielded", context={"goal_id": "g001"}
    )
    monkeypatch.setattr(budgeting, "get_run", lambda c, rid: prev_run)
    monkeypatch.setattr(budgeting, "list_runs", lambda c, pid: [prev_run])
    budgeting.resume(conn, PID, ["i_res"], "unblocked now")
    resumed_exec = repo.record(conn, repo.intents, PID, "i_res")["execution_json"]
    assert resumed_exec["blocked"] is False
    assert resumed_exec["outcome"] is None
    assert resumed_exec["awaiting_replan"] is False

    # 4. record_primitive() does NOT resurrect an invalidated primitive back to active
    rec1 = primitives.record_primitive(
        conn,
        PID,
        kind="capability_gadget",
        subtype="ssrf_sink",
        summary="SSRF on /old",
        project=project,
    )
    pid = rec1["id"]
    primitives.update_primitive(conn, PID, pid, status="invalidated")
    rec2 = primitives.record_primitive(
        conn,
        PID,
        kind="capability_gadget",
        subtype="ssrf_sink",
        summary="SSRF on /old",
        project=project,
    )
    assert rec2["deduplicated"] is True
    assert rec2["id"] == pid
    assert rec2["status"] == "invalidated"

    # 5. executor_roles filters superseded & invalidated primitives (not obsolete retired/invalid)
    from cyber_agent.scenarios.investigation import executor_roles

    chain_slice = executor_roles.build_role_context_slice(
        "chain_exploiter",
        primitives=[
            {"id": "p1", "kind": "auth", "status": "active"},
            {"id": "p2", "kind": "ssrf", "status": "invalidated"},
            {"id": "p3", "kind": "rce", "status": "superseded"},
        ],
    )
    assert [p["id"] for p in chain_slice["hot_primitives"]] == ["p1"]
    assert chain_slice["chain_opportunities"] == []


def test_agents_md_and_tool_descriptions_no_drift():
    root = Path(__file__).resolve().parents[2]
    agents_md = (
        root / "cyber_agent/scenarios/investigation/dast/prompts/AGENTS.md"
    ).read_text(encoding="utf-8")
    assert "insert_assets" not in agents_md

    tool_descs = json.loads(
        (root / "cyber_agent/prompts/tool-descriptions.json").read_text(encoding="utf-8")
    )
    assert "老化" in tool_descs["add_steps"]
    assert "低产出" in tool_descs["add_steps"]
    assert "SubGoal" in tool_descs["add_steps"]
    assert "最新优先" in tool_descs["get_asset_context.history"]
