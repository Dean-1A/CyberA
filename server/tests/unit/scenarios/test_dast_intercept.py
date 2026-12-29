"""Namespace-level intercept rules: write gate + dispatch gate."""

from contextlib import nullcontext
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    insert,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.api.dependencies import services
from cyber_agent.api.errors import install_errors
from cyber_agent.core.projects.models import Project, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import intercept, service
from cyber_agent.scenarios.investigation.dast import routes as dast_routes
from cyber_agent.scenarios.investigation.fgs import graph

PROJECT = "proj_" + "a" * 32
MIRRORED = (
    t.investigation_projects,
    t.investigation_dast_entries,
    t.investigation_project_scopes,
    t.investigation_intercept_rules,
    t.investigation_assets,
    t.investigation_project_assets,
    t.investigation_asset_observations,
    t.investigation_asset_relations,
    t.investigation_intent_assets,
    t.investigation_facts,
    t.investigation_goals,
    t.investigation_intents,
    t.investigation_intent_edges,
    t.investigation_subgoals,
)


@pytest.fixture
def store(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    for source in MIRRORED:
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
                        *[c.name for c in constraint.columns], name=constraint.name
                    )
                )
        Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(engine)
    from cyber_agent.core.projects.models import ProjectStatus as PS

    stub = SimpleNamespace(require_type=lambda expected: None, status=PS.ACTIVE)
    solving_state = {"phase": "solving", "active_goal_id": "g001"}
    monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (stub, solving_state))
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PROJECT,
                asset_realm="dast-shared",
                phase="solving",
                active_goal_id="g001",
                asset_revision=1,
            )
        )
    return engine


def dast_project():
    return Project.model_construct(
        id=PROJECT, project_type=ProjectType.DAST, status="active"
    )


def worker_run():
    return SimpleNamespace(
        run_id="r1",
        work_ref="intent-1",
        task_kind="execute",
        context={"goal_id": "g001"},
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=None)),
    )


def observe(store, target, **extra):
    with store.begin() as conn:
        return service.record_observations(
            conn,
            dast_project(),
            worker_run(),
            1,
            {
                "observations": [
                    {
                        "client_ref": "x",
                        "kind": "endpoint",
                        "target": target,
                        "method": "GET",
                        "summary": "surface",
                        **extra,
                    }
                ]
            },
        )


def test_rule_matching_allow_overrides_block(store):
    with store.begin() as conn:
        intercept.upsert_rule(conn, "domain_suffix", "gov.cn", "block")
        intercept.upsert_rule(conn, "domain_suffix", "safe.gov.cn", "allow")
        intercept.upsert_rule(conn, "cidr", "10.99.0.0/16", "block")
        rules = intercept.load_rules(conn)
    assert intercept.evaluate_host("portal.gov.cn", rules) == "block"
    assert intercept.evaluate_host("safe.gov.cn", rules) == "allow"
    assert intercept.evaluate_host("10.99.1.1", rules) == "block"
    assert intercept.evaluate_host("example.com", rules) is None


def test_empty_rules_change_nothing(store):
    with store.begin() as conn:
        assert intercept.blocked_hosts(conn, {"anything.gov.cn"}) == []
    observe(store, "https://anything.gov.cn/x")  # passes freely


def test_write_gate_rejects_blocked_host(store):
    with store.begin() as conn:
        intercept.upsert_rule(conn, "domain_suffix", "gov.cn", "block")
    with pytest.raises(repo.SolvingConflict, match="portal.gov.cn"):
        observe(store, "https://portal.gov.cn/app")


def test_foreign_target_asset_names_the_offender(store):
    good = observe(store, "https://target.test/good")
    foreign = "ast_" + "f" * 32
    with store.begin() as conn:
        with pytest.raises(repo.SolvingConflict, match="unknown asset id"):
            graph.add_steps(
                conn,
                PROJECT,
                "test",
                [
                    {
                        "from_facts": ["origin"],
                        "description": "step",
                        "target_asset_ids": [good["items"][0]["asset_id"], foreign],
                    }
                ],
                created_by_run_id=None,
            )


def test_dispatch_gate_rejects_out_of_scope_and_blocked(store, monkeypatch):
    good = observe(store, "https://target.test/good")
    bad = observe(store, "https://target.test/bad")
    blocked = observe(store, "https://blocked.test/x")  # observed before the rule exists
    with store.begin() as conn:
        intercept.upsert_rule(conn, "domain_suffix", "blocked.test", "block")

    from sqlalchemy import update

    with store.begin() as conn:
        conn.execute(
            update(t.investigation_project_assets)
            .where(
                t.investigation_project_assets.c.asset_id
                == bad["items"][0]["asset_id"]
            )
            .values(scope_status="out_of_scope")
        )

    def fake_create_intent(*args, **kwargs):
        raise AssertionError("gate must reject before intent creation")

    monkeypatch.setattr(repo, "create_intent", fake_create_intent)
    with store.begin() as conn:
        with pytest.raises(repo.SolvingConflict, match="out_of_scope"):
            graph.add_steps(
                conn,
                PROJECT,
                "test",
                [
                    {
                        "from_facts": ["origin"],
                        "description": "step",
                        "target_asset_ids": [
                            good["items"][0]["asset_id"],
                            bad["items"][0]["asset_id"],
                        ],
                    }
                ],
                created_by_run_id=None,
            )
        with pytest.raises(repo.SolvingConflict, match="blocked.test"):
            graph.add_steps(
                conn,
                PROJECT,
                "test",
                [
                    {
                        "from_facts": ["origin"],
                        "description": "step",
                        "target_asset_ids": [blocked["items"][0]["asset_id"]],
                    }
                ],
                created_by_run_id=None,
            )


def test_dispatch_gate_allows_clean_targets(store):
    good = observe(store, "https://target.test/good")
    with store.begin() as conn:
        conn.execute(
            insert(t.investigation_facts).values(
                id="f1",
                project_id=PROJECT,
                claim="seed",
                created_at=datetime.now(UTC),
            )
        )
    calls = []
    original = repo.create_intent

    def spy(*args, **kwargs):
        calls.append(kwargs.get("target_asset_ids"))
        return {"id": "i1"}

    repo.create_intent = spy
    try:
        with store.begin() as conn:
            graph.add_steps(
                conn,
                PROJECT,
                "test",
                [
                    {
                        "from_facts": ["f1"],
                        "description": "step",
                        "target_asset_ids": [good["items"][0]["asset_id"]],
                    }
                ],
                created_by_run_id=None,
            )
    finally:
        repo.create_intent = original
    assert calls == [[good["items"][0]["asset_id"]]]


def test_intercept_rules_route_roundtrip(store):
    app = FastAPI()
    install_errors(app)
    app.include_router(dast_routes.router)
    conn = store.connect()
    app.dependency_overrides[services] = lambda: SimpleNamespace(
        database=SimpleNamespace(
            connection=lambda: nullcontext(conn), transaction=store.begin
        )
    )
    client = TestClient(app)
    put = client.put(
        "/api/dast/intercept-rules",
        json={"kind": "domain_suffix", "value": "Gov.cn", "action": "block"},
    )
    assert put.status_code == 200
    listing = client.get("/api/dast/intercept-rules").json()
    assert "gov.cn" in listing["rules"]["block"]["domain_suffix"]
    invalid = client.put(
        "/api/dast/intercept-rules",
        json={"kind": "cidr", "value": "not-a-cidr", "action": "block"},
    )
    assert invalid.status_code == 422



def test_globally_known_asset_requires_current_project_membership(store):
    from sqlalchemy import select, update

    asset_id = observe(store, "https://foreign.test/known")["items"][0]["asset_id"]
    with store.begin() as conn:
        conn.execute(
            update(t.investigation_project_assets)
            .where(t.investigation_project_assets.c.asset_id == asset_id)
            .values(project_id="other-project")
        )
        assert conn.execute(select(t.investigation_assets.c.id).where(
            t.investigation_assets.c.id == asset_id
        )).scalar_one() == asset_id
        with pytest.raises(repo.SolvingConflict, match=asset_id):
            graph.add_steps(conn, PROJECT, "test", [{
                "from_facts": ["origin"], "description": "step",
                "target_asset_ids": [asset_id],
            }], created_by_run_id=None)
        repo.require_assets(conn, "other-project", [asset_id])
        repo.require_assets(conn, PROJECT, [])


def test_finish_intent_accepts_optional_artifacts_without_relaxing_other_fields():
    from pydantic import ValidationError

    from cyber_agent.scenarios.investigation.results import FinishIntentArguments

    values = {"fact_ids": ["f001"], "summary": "verified"}
    assert FinishIntentArguments(**values).artifacts == []
    assert FinishIntentArguments(**values, artifacts=["evidence/poc.txt"]).artifacts == ["evidence/poc.txt"]
    with pytest.raises(ValidationError):
        FinishIntentArguments(**values, artifacts=["x"] * 17)
    with pytest.raises(ValidationError):
        FinishIntentArguments(**values, unknown="x")
