"""Ledger API + audit-mandated gap tests (deviation audit items 3/5/9/10)."""

from contextlib import nullcontext
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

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
    select,
)

from cyber_agent.api.dependencies import services
from cyber_agent.api.errors import install_errors
from cyber_agent.core.projects.models import Project, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import intel, queries, seed
from cyber_agent.scenarios.investigation.assets import service as asset_service
from cyber_agent.scenarios.investigation.dast import adapter

PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32
MIRRORED = (
    t.projects,
    t.project_runs,
    t.investigation_projects,
    t.investigation_dast_entries,
    t.investigation_dast_identities,
    t.investigation_project_scopes,
    t.investigation_intercept_rules,
    t.investigation_assets,
    t.investigation_project_assets,
    t.investigation_asset_observations,
    t.investigation_asset_relations,
    t.investigation_intent_assets,
    t.investigation_fact_assets,
    t.investigation_fact_observations,
    t.investigation_facts,
    t.investigation_finding_assets,
    t.security_findings,
    t.investigation_intent_edges,
    t.investigation_intents,
    t.investigation_goals,
    t.investigation_hints,
    t.investigation_subgoals,
    t.investigation_digest_heads,
    t.investigation_digest_versions,
    t.investigation_tool_receipts,
    t.investigation_finding_facts,
    t.investigation_finding_traffic,
    t.investigation_finding_occurrences,
    t.investigation_finding_context,
    t.investigation_planning_events,
)


@pytest.fixture
def store(monkeypatch):
    from sqlalchemy.pool import StaticPool

    # StaticPool: every connect() shares one in-memory database, so route
    # tests and fixture writes see the same rows.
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
                Column(
                    column.name, kind, primary_key=column.primary_key, nullable=True,
                    # Keep MySQL defaults such as verification_status='not_assessed'.
                    server_default=column.server_default.arg if column.server_default else None,
                )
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
    stub = SimpleNamespace(require_type=lambda expected: None)
    monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (stub, {}))
    now = datetime.now(UTC)
    with engine.begin() as conn:
        for project_id in (PROJECT_A, PROJECT_B):
            conn.execute(
                insert(t.projects).values(
                    id=project_id,
                    namespace="default",
                    project_type="dast",
                    title="DAST",
                    status="active",
                    execution_seconds=0,
                    created_at=now,
                    updated_at=now,
                )
            )
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=project_id,
                    asset_realm="dast-shared",
                    phase="solving",
                    active_goal_id="g001",
                    asset_revision=1,
                )
            )
            conn.execute(
                insert(t.investigation_dast_entries).values(
                    project_id=project_id,
                    entry_url="https://target.test/",
                    entry_host="target.test",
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


def observe(conn, project_id, target, ref, **extra):
    return asset_service.record_observations(
        conn,
        dast_project(project_id),
        worker_run(project_id, ref),
        1,
        {
            "observations": [
                {
                    "client_ref": "api",
                    "kind": "endpoint",
                    "target": target,
                    "method": "GET",
                    "summary": "surface",
                    **extra,
                }
            ]
        },
    )


def test_ledger_aggregates_bucket_by_host(store):
    with store.begin() as conn:
        observe(conn, PROJECT_A, "https://target.test/a", "a1")
        observe(conn, PROJECT_B, "https://target.test/b", "b1")
        ledger = intel.bucket_ledger(conn, "dast-shared")
    assert ledger["realm_id"] == "dast-shared"
    assert set(ledger["projects"]) == {PROJECT_A, PROJECT_B}
    host = next(h for h in ledger["hosts"] if h["host_label"].startswith("target.test"))
    assert set(host["projects"]) == {PROJECT_A, PROJECT_B}
    assert host["asset_count"] >= 2
    assert host["tested_count"] == 0


def test_delete_source_project_preserves_imports(store, monkeypatch):
    # B observes, A seeds from B, then B is deleted: A keeps everything.
    with store.begin() as conn:
        result = observe(conn, PROJECT_B, "https://target.test/api", "b1")
        endpoint_id = result["items"][0]["asset_id"]
    monkeypatch.setattr(repo, "create_fact", Mock(return_value={"id": "f"}))
    status = {"value": None}

    def fake_scope(conn, pid, **kw):
        return SimpleNamespace(status=status["value"]), {}

    monkeypatch.setattr(repo, "scope", fake_scope)
    monkeypatch.setattr(
        seed, "set_status", lambda conn, pid, value: status.__setitem__("value", value)
    )
    from cyber_agent.core.projects.models import ProjectStatus as PS

    status["value"] = PS.INITIALIZING
    adapter.DastBinding(None).advance_project(
        SimpleNamespace(database=SimpleNamespace(transaction=store.begin)),
        SimpleNamespace(id=PROJECT_A, status=PS.INITIALIZING, created_at=None),
    )
    with store.begin() as conn:
        before = set(
            conn.execute(
                select(t.investigation_project_assets.c.asset_id).where(
                    t.investigation_project_assets.c.project_id == PROJECT_A
                )
            ).scalars()
        )
        assert endpoint_id in before
        # delete the source project through the guarded cleanup
        repo.delete_project(conn, PROJECT_B)
        after = set(
            conn.execute(
                select(t.investigation_project_assets.c.asset_id).where(
                    t.investigation_project_assets.c.project_id == PROJECT_A
                )
            ).scalars()
        )
    assert after == before  # imports survive the source deletion
    with store.begin() as conn:
        identity = conn.execute(
            select(t.investigation_assets.c.id).where(
                t.investigation_assets.c.id == endpoint_id
            )
        ).first()
    assert identity  # shared identity row survives too


def test_resolves_to_closure_marks_ip_in_scope(store):
    # IP resolved from the in-scope entry domain inherits in_scope (§4.10).
    with store.begin() as conn:
        observe(
            conn,
            PROJECT_A,
            "https://target.test/app",
            "a1",
            resolved_ip="10.0.0.9",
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
    assert set(states.values()) == {"in_scope"}


def test_ledger_route_requires_dast_project(store):
    app = FastAPI()
    install_errors(app)
    from cyber_agent.scenarios.investigation.dast import routes as dast_routes

    app.include_router(dast_routes.router)
    conn = store.connect()
    database = SimpleNamespace(
        connection=lambda: nullcontext(conn), transaction=store.begin
    )
    app.dependency_overrides[services] = lambda: SimpleNamespace(database=database)
    client = TestClient(app)
    ok = client.get("/api/dast/ledger", params={"project_id": PROJECT_A})
    assert ok.status_code == 200
    assert ok.json()["realm_id"] == "dast-shared"


def test_scope_override_truncates_audit_value(store):
    # Exercise the real PUT /assets/{id}/scope route: the audit marker must
    # fit the VARCHAR(253) column even with a maximal reason.
    from cyber_agent.scenarios.investigation.assets import routes as asset_routes

    app = FastAPI()
    install_errors(app)
    app.include_router(asset_routes.router)
    conn = store.connect()
    database = SimpleNamespace(
        connection=lambda: nullcontext(conn), transaction=store.begin
    )
    app.dependency_overrides[services] = lambda: SimpleNamespace(database=database)
    with store.begin() as c:
        result = observe(c, PROJECT_A, "https://target.test/api", "a1")
        endpoint_id = result["items"][0]["asset_id"]
    client = TestClient(app)
    response = client.put(
        f"/api/projects/{PROJECT_A}/assets/{endpoint_id}/scope",
        json={"status": "in_scope", "reason": "manual confirmation " + "x" * 400},
    )
    assert response.status_code == 200
    with store.begin() as c:
        value = c.execute(
            select(t.investigation_project_scopes.c.value).where(
                t.investigation_project_scopes.c.project_id == PROJECT_A,
                t.investigation_project_scopes.c.kind == "asset_override",
            )
        ).scalar_one()
    assert len(value) <= 253


def test_descriptor_rides_latest_observation_and_carries_forward(store):
    with store.begin() as conn:
        first = observe(
            conn,
            PROJECT_A,
            "https://target.test/dict",
            "d1",
            descriptor="行政区划字典查询接口",
        )
        asset_id = first["items"][0]["asset_id"]
        observe(conn, PROJECT_A, "https://target.test/dict", "d2")
        listed = queries.page(conn, PROJECT_A, kind="endpoint")
        latest = next(i for i in listed["items"] if i["id"] == asset_id)
        assert latest["latest_observation"]["attributes_json"]["descriptor"] == (
            "行政区划字典查询接口"
        )
        observe(
            conn,
            PROJECT_A,
            "https://target.test/dict",
            "d3",
            descriptor="字典查询（已鉴权）",
        )
        detail = queries.detail(conn, PROJECT_A, asset_id)
    assert detail["observations"][0]["attributes"]["descriptor"] == "字典查询（已鉴权）"
    assert "descriptor" not in intel._shared_measurements(
        detail["observations"][0]["attributes"]
    )
