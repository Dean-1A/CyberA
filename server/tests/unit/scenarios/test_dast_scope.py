"""Scope tri-state determination (design §4.10, M2c)."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, select

from cyber_agent.core.projects.models import Project, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import scope as asset_scope
from cyber_agent.scenarios.investigation.assets import seed, service
from cyber_agent.scenarios.investigation.dast import adapter
from cyber_agent.scenarios.investigation.findings import ReportFinding
from tests.binding_support import binding_stub

PROJECT_A = "proj_" + "a" * 32


def declarations(**overrides):
    base = {
        "entry_host": "target.test",
        "suffixes": [],
        "cidrs": [],
        "excludes": [],
    }
    base.update(overrides)
    return base


def test_judge_host_tri_state():
    judge = asset_scope.judge_host
    d = declarations(suffixes=["corp.example"], cidrs=["10.0.0.0/8"], excludes=["gov.cn"])
    assert judge("domain", "target.test", d) == "in_scope"
    assert judge("domain", "api.corp.example", d) == "in_scope"
    assert judge("ip", "10.1.2.3", d) == "in_scope"
    assert judge("domain", "portal.gov.cn", d) == "out_of_scope"
    assert judge("domain", "other.example", d) == "unknown"
    assert judge("ip", "192.168.1.1", d) == "unknown"
    # no declarations at all -> everything unknown (legacy behaviour)
    assert judge("domain", "target.test", declarations(entry_host=None)) == "unknown"


def test_judge_topology_members_inherit_host_state():
    from cyber_agent.scenarios.investigation.assets.identity import normalize
    from cyber_agent.scenarios.investigation.assets.models import ObservationInput

    observation = ObservationInput(
        client_ref="api",
        kind="endpoint",
        target="https://target.test/app",
        method="GET",
        summary="entry surface",
    )
    topology = normalize(observation)
    states = asset_scope.judge_topology(topology, declarations())
    assert states and set(states) == {"in_scope"}
    outside = asset_scope.judge_topology(
        normalize(
            ObservationInput(
                client_ref="o",
                kind="endpoint",
                target="https://other.example/x",
                method="GET",
                summary="elsewhere",
            )
        ),
        declarations(),
    )
    assert set(outside) == {"unknown"}


@pytest.fixture
def store(monkeypatch):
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
    project = SimpleNamespace(require_type=lambda expected: None)
    monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (project, {}))
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PROJECT_A, asset_realm="dast-shared"
            )
        )
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=PROJECT_A,
                entry_url="https://target.test/",
                entry_host="target.test",
            )
        )
        asset_scope.record_declaration(
            conn, PROJECT_A, "domain_suffix", "corp.example", "user"
        )
        asset_scope.record_declaration(conn, PROJECT_A, "cidr", "10.0.0.0/8", "user")
        asset_scope.record_declaration(
            conn, PROJECT_A, "exclude", "gov.cn", "user"
        )
    return engine


def dast_run():
    return SimpleNamespace(
        run_id="r1",
        work_ref="intent-1",
        task_kind="execute",
        context={"goal_id": "g"},
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=None)),
    )


def test_record_observations_judges_membership_states(store):
    project = Project.model_construct(
        id=PROJECT_A, project_type=ProjectType.DAST, status="active"
    )
    payload = {
        "observations": [
            {
                "client_ref": "entry",
                "kind": "endpoint",
                "target": "https://target.test/app",
                "method": "GET",
                "summary": "entry surface",
            },
            {
                "client_ref": "corp",
                "kind": "domain",
                "target": "api.corp.example",
                "summary": "declared sibling",
            },
            {
                "client_ref": "out",
                "kind": "domain",
                "target": "portal.gov.cn",
                "summary": "excluded",
            },
            {
                "client_ref": "stranger",
                "kind": "domain",
                "target": "random.example",
                "summary": "unknown host",
            },
        ]
    }
    with store.begin() as conn:
        result = service.record_observations(conn, project, dast_run(), 1, payload)
        statuses = {item["client_ref"]: item["scope_status"] for item in result["items"]}
        assert statuses == {
            "entry": "in_scope",
            "corp": "in_scope",
            "out": "out_of_scope",
            "stranger": "unknown",
        }
        # membership rows carry the states; scenes without scope declarations keep the constant unknown.
        rows = {
            row["asset_id"]: row["scope_status"]
            for row in conn.execute(
                select(
                    t.investigation_project_assets.c.asset_id,
                    t.investigation_project_assets.c.scope_status,
                )
            ).mappings()
        }
        assert set(rows.values()) <= {"in_scope", "out_of_scope", "unknown"}
        assert "in_scope" in rows.values() and "unknown" in rows.values()


def test_seeding_rejudges_imports_against_local_declarations(store, monkeypatch):
    from sqlalchemy import insert as sql_insert

    # Peer project B shares the bucket and has a different entry: same host.
    project_b = "proj_" + "b" * 32
    with store.begin() as conn:
        conn.execute(
            sql_insert(t.investigation_projects).values(
                project_id=project_b, asset_realm="dast-shared"
            )
        )
        conn.execute(
            sql_insert(t.investigation_dast_entries).values(
                project_id=project_b,
                entry_url="https://target.test/",
                entry_host="target.test",
            )
        )
        peer = Project.model_construct(
            id=project_b, project_type=ProjectType.DAST, status="active"
        )
        service.record_observations(
            conn,
            peer,
            SimpleNamespace(
                run_id="rb",
                work_ref="intent-b",
                task_kind="execute",
                context={"goal_id": "g"},
                spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=None)),
            ),
            1,
            {
                "observations": [
                    {
                        "client_ref": "api",
                        "kind": "endpoint",
                        "target": "https://target.test/app",
                        "method": "GET",
                        "summary": "peer surface",
                    }
                ]
            },
        )
    monkeypatch.setattr(adapter.repo, "create_fact", Mock())
    status = {"value": None}
    monkeypatch.setattr(
        adapter.repo,
        "scope",
        lambda conn, pid, **kw: (SimpleNamespace(status=status["value"]), {}),
    )

    def fake_set_status(conn, pid, value):
        status["value"] = value

    monkeypatch.setattr(seed, "set_status", fake_set_status)
    from cyber_agent.core.projects.models import ProjectStatus as PS

    status["value"] = PS.INITIALIZING
    scenario = SimpleNamespace(database=SimpleNamespace(transaction=store.begin))
    adapter.DastBinding(None).advance_project(
        scenario,
        SimpleNamespace(id=PROJECT_A, status=PS.INITIALIZING, created_at=None),
    )
    with store.begin() as conn:
        states = {
            row["asset_id"]: row["scope_status"]
            for row in conn.execute(
                select(
                    t.investigation_project_assets.c.asset_id,
                    t.investigation_project_assets.c.scope_status,
                ).where(t.investigation_project_assets.c.project_id == PROJECT_A)
            ).mappings()
        }
    # The whole imported subtree is in_scope for A: entry host matches.
    assert states and set(states.values()) == {"in_scope"}


def test_apply_declarations_upgrades_unknown_only(store):
    from cyber_agent.persistence.database import utc_now

    project = Project.model_construct(
        id=PROJECT_A, project_type=ProjectType.DAST, status="active"
    )
    with store.begin() as conn:
        result = service.record_observations(
            conn,
            project,
            dast_run(),
            1,
            {
                "observations": [
                    {
                        "client_ref": "stranger",
                        "kind": "domain",
                        "target": "random.example",
                        "summary": "unknown host",
                    },
                    {
                        "client_ref": "out",
                        "kind": "domain",
                        "target": "portal.gov.cn",
                        "summary": "excluded",
                    },
                ]
            },
        )
        statuses = {item["client_ref"]: item["scope_status"] for item in result["items"]}
        assert statuses == {"stranger": "unknown", "out": "out_of_scope"}
        before = utc_now()
        asset_scope.record_declaration(
            conn, PROJECT_A, "domain_suffix", "random.example", "agent"
        )
        upgraded = asset_scope.apply_declarations(conn, PROJECT_A)
        rows = {
            row["asset_label"]: row["scope_status"]
            for row in conn.execute(
                select(
                    t.investigation_assets.c.label.label("asset_label"),
                    t.investigation_project_assets.c.scope_status,
                )
                .join(
                    t.investigation_assets,
                    t.investigation_assets.c.id
                    == t.investigation_project_assets.c.asset_id,
                )
            ).mappings()
        }
        # re-running is a no-op: nothing is unknown any more
        assert asset_scope.apply_declarations(conn, PROJECT_A) == 0
    assert upgraded >= 1
    assert rows["random.example"] == "in_scope"
    assert rows["portal.gov.cn"] == "out_of_scope"  # never regresses
    assert before is not None


def decide_invocation(name, arguments):
    return SimpleNamespace(
        tool_name=name, arguments=arguments, attempt=1, tool_call_id="c1"
    )


def test_declare_scope_tool_rescopes_with_agent_audit(store):
    from cyber_agent.scenarios.investigation.assets import tools as asset_tools

    project = Project.model_construct(
        id=PROJECT_A, project_type=ProjectType.DAST, status="active"
    )
    run = dast_run()
    run.task_kind = "decide"
    with store.begin() as conn:
        service.record_observations(
            conn,
            project,
            dast_run(),
            1,
            {
                "observations": [
                    {
                        "client_ref": "api",
                        "kind": "domain",
                        "target": "src-api.random.example",
                        "summary": "backend surface",
                    }
                ]
            },
        )
        value = asset_tools.execute(
            conn,
            project,
            run,
            decide_invocation(
                "declare_scope",
                {
                    "entries": [
                        {"kind": "domain_suffix", "value": "Random.Example."},
                        {"kind": "cidr", "value": "10.0.0.0/8"},
                    ],
                    "reason": "授权说明：范围为该入口渗透后到达的内部资产",
                },
            ), binding=binding_stub())
        rows = conn.execute(
            select(
                t.investigation_project_scopes.c.kind,
                t.investigation_project_scopes.c.value,
                t.investigation_project_scopes.c.source,
            )
        ).all()
        again = asset_tools.execute(
            conn,
            project,
            run,
            decide_invocation(
                "declare_scope",
                {
                    "entries": [
                        {"kind": "domain_suffix", "value": "random.example"}
                    ],
                    "reason": "repeat",
                },
            ), binding=binding_stub())
    assert value["saved"] is True and value["upgraded"] >= 1
    assert {"kind": "domain_suffix", "value": "random.example"} in value["added"]
    assert ("domain_suffix", "random.example", "agent") in rows
    assert ("cidr", "10.0.0.0/8", "agent") in rows
    # bounded audit row quoting the authorization basis
    assert any(
        kind == "scope_reason" and "授权说明" in val and source == "agent"
        for kind, val, source in rows
    )
    # The sqlite mirror has no unique key on scopes; production MySQL dedupes
    # via uk_inv_project_scope, so only assert the repeat call succeeds here.
    assert again["saved"] is True


def test_declare_scope_rejects_execute(store):
    from cyber_agent.scenarios.investigation.assets import tools as asset_tools

    project = Project.model_construct(
        id=PROJECT_A, project_type=ProjectType.DAST, status="active"
    )
    invocation = decide_invocation(
        "declare_scope",
        {"entries": [{"kind": "domain_suffix", "value": "random.example"}], "reason": "x"},
    )
    with store.begin() as conn:
        with pytest.raises(repo.SolvingConflict, match="Decide"):
            asset_tools.execute(conn, project, dast_run(), invocation, binding=binding_stub())


def test_declare_scope_exposed_only_for_decide():
    from cyber_agent.scenarios.investigation import live_tools
    from cyber_agent.scenarios.investigation.assets import tools as asset_tools
    from cyber_agent.scenarios.investigation.dast import adapter
    from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE, EXECUTE

    binding = adapter.DastBinding(None)

    def names(kind):
        return {spec["name"] for spec in live_tools.tool_specs(kind, binding)}

    assert "declare_scope" in names(DECIDE)
    assert "declare_scope" not in names(EXECUTE)
    assert "declare_scope" in {
        spec["name"] for spec in asset_tools.specs(DECIDE, report_model=ReportFinding)
    }
