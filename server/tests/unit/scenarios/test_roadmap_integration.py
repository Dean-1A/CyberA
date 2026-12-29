"""End-to-end integration tests wiring all 4 roadmap phases together."""

from __future__ import annotations

from datetime import UTC, datetime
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
)

from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.reports import artifacts, storage
from cyber_agent.scenarios.investigation import (
    capability_flags,
    correction_tracker,
    eval_benchmark,
    policy_engine,
    project_outcomes,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding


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
        t.investigation_intents,
        t.investigation_intent_edges,
        t.investigation_intent_assets,
        t.investigation_planning_events,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_fact_assets,
        t.investigation_fact_observations,
        t.investigation_dast_entries,
        t.investigation_project_scopes,
        t.investigation_intercept_rules,
        t.security_findings,
        t.investigation_finding_context,
        t.investigation_finding_facts,
        t.investigation_digest_versions,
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
                    autoincrement=col.autoincrement if col.primary_key and col.name == "pk_id" else "auto",
                )
            )
        Table(src.name, sqlite_meta, *cols)
    sqlite_meta.create_all(engine)
    now = datetime.now(UTC)
    pid = "proj_" + "a" * 32
    with engine.begin() as conn:
        conn.execute(
            insert(t.projects).values(
                id=pid,
                namespace="default",
                project_type="dast",
                title="Roadmap E2E",
                status="active",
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
                asset_revision=0,
                decide_quiet_mode=False,
                egress_pacing="off",
                operator_attended=False,
            )
        )
        conn.execute(
            insert(t.investigation_goals).values(
                id="g001",
                project_id=pid,
                description="test goal",
                status="active",
                seed_facts_json=["origin"],
                proposed_by="system",
                created_at=now,
            )
        )
        yield conn, pid
    engine.dispose()


def test_dast_binding_wires_all_new_live_tools(db_conn, tmp_path, monkeypatch):
    conn, pid = db_conn
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))
    binding = DastBinding()
    exec_tools = {spec["name"] for spec in binding.live_tool_specs("execute")}
    decide_tools = {spec["name"] for spec in binding.live_tool_specs("decide")}

    assert {
        "register_project_harness",
        "list_project_harnesses",
        "allocate_oob_token",
        "poll_oob_interactions",
        "record_primitive",
        "list_primitives",
        "upsert_hypothesis",
        "list_hypotheses",
    } <= exec_tools
    assert {"record_primitive", "list_primitives", "upsert_hypothesis", "list_hypotheses"} <= decide_tools
    assert "allocate_oob_token" not in decide_tools

    project = SimpleNamespace(
        id=pid,
        project_type=ProjectType.DAST,
        status=ProjectStatus.ACTIVE,
        capabilities=CAPABILITIES[ProjectType.DAST],
        require_capability=lambda cap: None,
    )
    run = SimpleNamespace(run_id=f"{pid}/exec/1", work_ref="i001")

    # OOB live tool through DastBinding
    oob_res = binding.handle_live_tool(
        conn, project, run, SimpleNamespace(tool_name="allocate_oob_token", arguments={"protocol": "http", "note": "ssrf"}), None
    )
    assert oob_res["token"] and oob_res["probe_id"]

    # Primitive live tool through DastBinding
    prim_res = binding.handle_live_tool(
        conn,
        project,
        run,
        SimpleNamespace(
            tool_name="record_primitive",
            arguments={
                "kind": "capability_gadget",
                "subtype": "ssrf_sink",
                "summary": "SSRF in /api/fetch",
            },
        ),
        None,
    )
    assert prim_res["primitive"]["id"] == "p001"

    # Hypothesis live tool through DastBinding
    hyp_res = binding.handle_live_tool(
        conn,
        project,
        run,
        SimpleNamespace(
            tool_name="upsert_hypothesis",
            arguments={"title": "SSRF to internal admin", "statement": "Pivot via SSRF"},
        ),
        None,
    )
    assert hyp_res["hypothesis"]["id"] == "hyp001"

    # Decide runtime_extras surfaces active primitives & hypothesis tree
    extras = binding.runtime_extras(conn, project, {"active_goal_id": "g001"}, "decide")
    assert len(extras["active_primitives"]) == 1
    assert extras["hypothesis_tree"]["counts"]["total"] == 1


def test_withdraw_facts_automatically_enqueues_review_queue_in_transaction(db_conn):
    conn, pid = db_conn
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_facts).values(
            id="f001",
            project_id=pid,
            claim="Endpoint exposes admin records",
            evidence="HTTP 200 ...",
            created_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_finding_facts).values(
            project_id=pid,
            finding_id=42,
            fact_id="f001",
        )
    )

    repo.withdraw_facts(conn, pid, ["f001"], "corrected by f002: false alarm")
    queue = correction_tracker.list_review_queue(conn, pid, status="pending")
    assert len(queue) == 1
    assert queue[0]["target_kind"] == "finding"
    assert queue[0]["target_id"] == "42"
    assert queue[0]["trigger_kind"] == "fact_corrected"


def test_capability_flags_instant_rollback_and_policy_versioning(db_conn, tmp_path):
    conn, pid = db_conn
    project = SimpleNamespace(
        id=pid,
        capabilities=CAPABILITIES[ProjectType.DAST],
        require_capability=lambda cap: None,
    )
    flags = capability_flags.save(
        conn,
        project,
        {"passive_ingestion": False, "skeptic_verifier_mode": "enforce"},
    )
    assert flags["passive_ingestion"] is False
    assert flags["skeptic_verifier_mode"] == "enforce"

    p1 = policy_engine.save_policy(
        conn,
        pid,
        policy_engine.ProjectPolicySpec(
            in_scope_domains=["app.target.test"],
            token_budget_limit=500_000,
        ),
    )
    assert p1.version == 1
    out = project_outcomes.create_outcome_snapshot(
        conn,
        pid,
        run_status="completed",
        goal_outcome="converged",
        summary={"reported_count": 1},
    )
    assert out["version"] == 1


def test_frozen_historical_report_manifest_and_offline_benchmark(tmp_path):
    report_md = "# Security Report\n## Findings\nAuthorization: Bearer real-secret-token-xyz\nEvidence confirms issue on /api/orders with sufficient detail for report validation. " * 3
    v1 = storage.save_report(
        "proj_" + "b" * 32,
        report_md,
        "model-1",
        outcome_version=1,
        traffic_files=[("evidence/req.txt", b"GET /api HTTP/1.1\r\nCookie: sid=topsecret\r\n\r\n")],
        root=tmp_path,
    )
    bundle_ext = artifacts.export_frozen_bundle(
        "proj_" + "b" * 32,
        revision=v1["revision"],
        delivery_mode="external_delivery",
        root=tmp_path,
    )
    assert b"topsecret" not in bundle_ext
    assert b"real-secret-token-xyz" not in bundle_ext

    # Run the offline evaluation benchmark suite end-to-end
    report = eval_benchmark.run_offline_benchmark_suite()
    assert report.false_positive_interception_rate.rate == 1.0
    assert report.positive_recall.rate == 1.0
    assert report.governance_all_zero is True


def test_withdraw_facts_propagates_mysql_deadlock_and_never_swallows_contention(db_conn, monkeypatch):
    from sqlalchemy.exc import OperationalError

    conn, pid = db_conn
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_facts).values(
            id="f010",
            project_id=pid,
            claim="Claim under lock",
            evidence="Evidence",
            created_at=now,
        )
    )

    class _FakeDeadlock(Exception):
        args = (1213, "Deadlock found when trying to get lock; try restarting transaction")

    def _raise_deadlock(*a, **kw):
        raise OperationalError("INSERT", {}, _FakeDeadlock())

    monkeypatch.setattr(correction_tracker, "on_fact_changed", _raise_deadlock)
    with pytest.raises(OperationalError):
        repo.withdraw_facts(conn, pid, ["f010"], "retracted")


def test_passive_role_endpoints_do_not_block_dast_completion_gates(db_conn):
    from cyber_agent.scenarios.investigation.dast import adapter

    conn, pid = db_conn
    now = datetime.now(UTC)
    for aid, role in (("a_live", "discovered"), ("a_passive", "passive"), ("a_imp", "imported")):
        conn.execute(
            insert(t.investigation_assets).values(
                id=aid,
                namespace="default",
                realm_id="r1",
                kind="endpoint",
                identity_digest=f"digest-{aid}",
                identity_json={"host": "app.target.test"},
                label=f"GET https://app.target.test/{aid}",
                created_at=now,
            )
        )
        conn.execute(
            insert(t.investigation_project_assets).values(
                project_id=pid,
                asset_id=aid,
                role=role,
                scope_status="in_scope",
                first_seen_at=now,
                last_seen_at=now,
            )
        )

    assert adapter.in_scope_target_count(conn, pid) == 1
    untested = adapter.untested_target_assets(conn, pid)
    assert len(untested) == 1 and "a_live" in untested[0]
    gap = adapter._new_in_scope_target_assets_gap(
        conn, pid, "g001", datetime(2020, 1, 1, tzinfo=UTC), 5
    )
    assert gap is not None and gap.startswith("1 in-scope target asset")


def test_dast_binding_wires_tier0_prescreen_playbooks_chains_and_cleanup(
    db_conn, tmp_path, monkeypatch
):
    from cyber_agent.core.errors import StateConflict
    from cyber_agent.scenarios.investigation import (
        playbook_memory,
        primitives,
        tier0_engine,
    )
    from cyber_agent.scenarios.investigation.dast import adapter

    conn, pid = db_conn
    now = datetime.now(UTC)
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))

    binding = DastBinding()
    assert "run_tier0_prescreen" in {s["name"] for s in binding.live_tool_specs("execute")}
    assert "run_tier0_prescreen" not in {s["name"] for s in binding.live_tool_specs("decide")}

    conn.execute(
        insert(t.investigation_dast_entries).values(
            project_id=pid,
            entry_url="https://app.target.test/",
            entry_host="app.target.test",
        )
    )
    project = SimpleNamespace(
        id=pid,
        namespace="default",
        project_type=ProjectType.DAST,
        status=ProjectStatus.ACTIVE,
        capabilities=CAPABILITIES[ProjectType.DAST],
        require_capability=lambda cap: None,
    )
    run = SimpleNamespace(run_id=f"{pid}/exec/t0", work_ref="i001")

    # Mock tier0_engine transport to avoid real network I/O
    monkeypatch.setattr(
        tier0_engine,
        "make_httpx_transport",
        lambda **kw: (
            lambda req: tier0_engine.ProbeResponse(status_code=200, body=b'{"ok":true}')
        ),
    )
    res = binding.handle_live_tool(
        conn,
        project,
        run,
        SimpleNamespace(
            tool_name="run_tier0_prescreen",
            arguments={
                "mode": "liveness",
                "endpoints": [
                    "https://app.target.test/api/health",
                    "https://evil.outside.test/api/secret",
                ],
            },
        ),
        None,
    )
    assert res["mode"] == "liveness"
    assert res["probed_count"] == 1
    assert res["skipped_out_of_scope_count"] == 1

    # Feature-flag rollback disables run_tier0_prescreen cleanly.
    capability_flags.save(conn, project, {"tier0_diff": False})
    with pytest.raises(StateConflict, match="tier0_diff"):
        binding.handle_live_tool(
            conn,
            project,
            run,
            SimpleNamespace(
                tool_name="run_tier0_prescreen",
                arguments={"mode": "liveness", "endpoints": ["https://app.target.test/a"]},
            ),
            None,
        )

    # Playbook matching + chain opportunities in runtime_extras
    pb = playbook_memory.propose_playbook(
        conn,
        "default",
        playbook_kind="tactic",
        tech_stack="spring-boot,nginx",
        title="Spring Boot Actuator Probe",
        content={"steps": ["Check /actuator/env safely"]},
        provenance={"skeptic_verified": True, "human_confirmed": True},
    )
    playbook_memory.evaluate_playbook_shadow(
        conn,
        "default",
        pb["id"],
        baseline_metrics={
            "detected_findings": 5,
            "total_findings": 10,
            "false_positives": 1,
            "total_negative_controls": 10,
        },
        candidate_metrics={
            "detected_findings": 8,
            "total_findings": 10,
            "false_positives": 1,
            "total_negative_controls": 10,
        },
        auto_activate=True,
    )
    conn.execute(
        insert(t.investigation_asset_observations).values(
            id="obs1",
            project_id=pid,
            asset_id="a1",
            run_id="r1",
            attempt=1,
            intent_id="i1",
            source_kind="live_probe",
            summary="Detected Spring Boot",
            attributes_json={"technologies": ["spring-boot"]},
            created_at=now,
        )
    )
    primitives.record_primitive(
        conn,
        pid,
        kind="capability_gadget",
        subtype="ssrf_sink",
        summary="SSRF on /api/fetch",
        project=project,
    )
    primitives.record_primitive(
        conn,
        pid,
        kind="domain_object_pool",
        subtype="internal_service",
        summary="Internal 10.0.0.5:8080",
        attributes={"host_port": "10.0.0.5:8080"},
        project=project,
    )
    extras = binding.runtime_extras(conn, project, {"active_goal_id": "g001"}, "decide")
    assert len(extras["matched_playbooks"]) == 1
    assert extras["matched_playbooks"][0]["title"] == "Spring Boot Actuator Probe"
    assert len(extras["chain_opportunities"]) >= 1

    # deletion_cleanup removes harnesses & static-artifacts (including read-only 0o444 files)
    h_dir = tmp_path / "harnesses" / pid
    s_dir = tmp_path / "static-artifacts" / pid / "ab"
    h_dir.mkdir(parents=True)
    s_dir.mkdir(parents=True)
    (h_dir / "sign.py").write_text("x = 1")
    ro_file = s_dir / "bundle.js"
    ro_file.write_text("console.log(1)")
    ro_file.chmod(0o444)

    monkeypatch.setattr(adapter.repo, "scope", lambda *a, **kw: (project, {"workspace_url": None}))
    cleanup = binding.deletion_cleanup(None, project)
    cleanup()
    assert not h_dir.exists()
    assert not (tmp_path / "static-artifacts" / pid).exists()


def test_passive_pipelines_skip_write_tx_when_idle_and_log_warnings(tmp_path, monkeypatch, caplog):
    import logging
    import sqlite3
    from contextlib import contextmanager

    from cyber_agent.scenarios.investigation import capability_flags, traffic
    from cyber_agent.scenarios.investigation.dast import adapter

    pid = "proj_" + "7" * 32
    traffic_dir = tmp_path / "traffic"
    proj_dir = traffic_dir / pid
    proj_dir.mkdir(parents=True)
    index_path = proj_dir / "index.sqlite"
    with sqlite3.connect(index_path) as sconn:
        sconn.execute("CREATE TABLE exchanges (id TEXT, status INTEGER)")
        sconn.execute("INSERT INTO exchanges VALUES ('t1', 200)")
        sconn.commit()

    monkeypatch.setattr(traffic, "root", lambda: traffic_dir)
    monkeypatch.setattr(
        capability_flags,
        "load",
        lambda conn, proj: {"passive_ingestion": True, "static_harvester": True},
    )

    tx_opened = 0

    class _FakeConn:
        def execute(self, *a, **kw):
            return SimpleNamespace(
                mappings=lambda: SimpleNamespace(
                    one_or_none=lambda: {
                        "passive_traffic_rowid": 1,
                        "static_harvester_rowid": 1,
                    }
                )
            )

    class _FakeDB:
        @contextmanager
        def connection(self):
            yield _FakeConn()

        @contextmanager
        def transaction(self):
            nonlocal tx_opened
            tx_opened += 1
            yield _FakeConn()

    binding = DastBinding()
    project = SimpleNamespace(id=pid, capabilities=CAPABILITIES[ProjectType.DAST])
    scenario = SimpleNamespace(database=_FakeDB())

    # Watermarks already at 1 == max rowid -> ZERO write transactions opened!
    binding._advance_passive_pipelines(scenario, project)
    assert tx_opened == 0

    # Broken DB logs a warning instead of failing silently.
    class _BrokenDB:
        @contextmanager
        def connection(self):
            raise RuntimeError("db temporarily unavailable")
            yield  # pragma: no cover

    with caplog.at_level(logging.WARNING, logger=adapter.__name__):
        binding._advance_passive_pipelines(SimpleNamespace(database=_BrokenDB()), project)
    assert any("watermark load failed" in rec.message for rec in caplog.records)


def test_after_create_republishes_gateway_policies_and_terminal_paths_create_outcomes(
    db_conn, monkeypatch
):
    from cyber_agent.scenarios.investigation import binding as binding_module
    from cyber_agent.scenarios.investigation import scenario as scenario_module
    from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

    conn, pid = db_conn
    now = datetime.now(UTC)

    # 1. after_create calls policy_engine.republish_gateway_policies
    policy_calls = []
    monkeypatch.setattr(scenario_module.pacing, "republish", lambda db: None)
    monkeypatch.setattr(scenario_module.request_headers, "republish", lambda db: None)
    monkeypatch.setattr(
        scenario_module.policy_engine,
        "republish_gateway_policies",
        policy_calls.append,
    )
    proj = SimpleNamespace(
        id=pid,
        status=ProjectStatus.ACTIVE,
        capabilities=CAPABILITIES[ProjectType.DAST],
        elapsed_execution_seconds=lambda _now: 9999.0,
    )
    InvestigationScenario.after_create(SimpleNamespace(database="db-handle"), proj, {})
    assert policy_calls == ["db-handle"]

    # 2. complete_goal creates ProjectOutcome V1
    binding = DastBinding()
    monkeypatch.setattr(binding, "validate_completion", lambda *a: "converged_no_findings")
    monkeypatch.setattr(binding, "achieve_goal", lambda *a, **kw: {"id": "i-done"})
    monkeypatch.setattr(
        binding_module,
        "set_status",
        lambda _conn, _pid, status: SimpleNamespace(id=pid, status=status),
    )
    binding.complete_goal(
        conn,
        proj,
        SimpleNamespace(worker_profile="pi", run_id="r-decide"),
        SimpleNamespace(from_facts=["origin"], description="done"),
    )
    v1 = project_outcomes.get_outcome(conn, pid)
    assert v1 is not None
    assert v1["version"] == 1
    assert v1["run_status"] == "completed"
    assert v1["goal_outcome"] == "converged_no_findings"

    # 3. finalize_project creates ProjectOutcome V2
    scenario = object.__new__(InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = SimpleNamespace(
        validate_manual_finalize=lambda *a: None,
        timed_out=lambda *a: True,
    )
    scenario.configured_timeout = lambda _conn: 30
    scenario.execution_budget = lambda _conn: 30
    monkeypatch.setattr(
        scenario_module,
        "set_status",
        lambda _conn, _pid, status: SimpleNamespace(id=pid, status=status),
    )
    conn.execute(
        t.investigation_projects.update()
        .where(t.investigation_projects.c.project_id == pid)
        .values(phase="awaiting_goal_decision")
    )
    scenario.finalize_project(conn, proj)
    v2 = project_outcomes.get_outcome(conn, pid)
    assert v2["version"] == 2
    assert v2["parent_version"] == 1
    assert v2["reason"] == "manual_finalize"

    # 4. expire_project creates ProjectOutcome V3 on timeout
    assert scenario.expire_project(conn, proj) is True
    v3 = project_outcomes.get_outcome(conn, pid)
    assert v3["version"] == 3
    assert v3["run_status"] == "timed_out"
    assert v3["goal_outcome"] == "timed_out"
    _ = now
