"""Unit tests for atomic project scope deletion (Item 4) and gateway scope consistency (Item 6)."""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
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
    select,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.api.dependencies import services
from cyber_agent.api.errors import install_errors
from cyber_agent.core.projects.models import Project, ProjectType
from cyber_agent.core.projects.service import ProjectService
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import policy_engine as pe
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import routes as asset_routes
from cyber_agent.scenarios.investigation.assets import service as asset_service

PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32

MIRRORED = (
    t.projects,
    t.project_runs,
    t.investigation_projects,
    t.investigation_goals,
    t.investigation_subgoals,
    t.investigation_facts,
    t.investigation_intents,
    t.investigation_intent_edges,
    t.investigation_hints,
    t.investigation_planning_events,
    t.investigation_tool_receipts,
    t.investigation_digest_heads,
    t.investigation_digest_versions,
    t.investigation_dast_entries,
    t.investigation_dast_identities,
    t.investigation_project_scopes,
    t.investigation_project_policies,
    t.investigation_intercept_rules,
    t.investigation_assets,
    t.investigation_project_assets,
    t.investigation_asset_observations,
    t.investigation_asset_relations,
    t.investigation_intent_assets,
    t.investigation_fact_assets,
    t.investigation_fact_observations,
    t.investigation_finding_context,
    t.investigation_finding_occurrences,
    t.investigation_finding_assets,
    t.investigation_finding_facts,
    t.investigation_finding_traffic,
    t.investigation_passive_signals,
    t.investigation_harnesses,
    t.investigation_primitives,
    t.investigation_hypotheses,
    t.investigation_oob_probes,
    t.investigation_review_queue,
    t.investigation_project_outcomes,
    t.security_findings,
)


class _SQLiteDatabase:
    """Minimal Database wrapper matching server's Database.connection()/transaction()."""

    def __init__(self, engine):
        self.engine = engine

    @contextmanager
    def connection(self):
        with self.engine.connect() as conn:
            yield conn

    @contextmanager
    def transaction(self):
        with self.engine.begin() as conn:
            yield conn


@pytest.fixture
def engine():
    eng = create_engine(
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
                    column.name,
                    kind,
                    primary_key=column.primary_key,
                    nullable=True,
                    server_default=(
                        column.server_default.arg if column.server_default else None
                    ),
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
    metadata.create_all(eng)
    now = datetime.now(UTC)
    with eng.begin() as conn:
        for pid, entry_host in (
            (PROJECT_A, "app.target.example"),
            (PROJECT_B, "other.example"),
        ):
            conn.execute(
                insert(t.projects).values(
                    id=pid,
                    namespace="default",
                    project_type="dast",
                    title=f"DAST {pid[-4:]}",
                    status="active",
                    execution_seconds=0,
                    created_at=now,
                    updated_at=now,
                )
            )
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=pid,
                    asset_realm="dast-shared",
                    phase="solving",
                    active_goal_id="g001",
                    asset_revision=1,
                    policy_version=1,
                    capability_flags_json=None,
                )
            )
            conn.execute(
                insert(t.investigation_dast_entries).values(
                    project_id=pid,
                    entry_url=f"https://{entry_host}/",
                    entry_host=entry_host,
                    seeded_at=now,
                )
            )
    yield eng
    eng.dispose()


def _load_scope_enforcer():
    gateway_dir = Path(__file__).resolve().parents[3] / "deploy/images/egress-gateway"
    sys.path.insert(0, str(gateway_dir))
    try:
        spec = importlib.util.spec_from_file_location(
            "scope_enforcer_consistency_ut", gateway_dir / "scope_enforcer.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(str(gateway_dir))


def _dast_project(project_id: str) -> Project:
    return Project.model_construct(
        id=project_id, project_type=ProjectType.DAST, status="active"
    )


def _worker_run(ref: str):
    return SimpleNamespace(
        run_id=f"run-{ref}",
        work_ref=f"intent-{ref}",
        task_kind="execute",
        context={"goal_id": "g001"},
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=None)),
    )


# ---------------------------------------------------------------------------
# Item 4: Atomic deletion of investigation_project_scopes
# ---------------------------------------------------------------------------


def test_delete_project_removes_project_scopes_and_preserves_other_projects(engine):
    assert t.investigation_project_scopes in t.INVESTIGATION_PRODUCT_TABLES

    now = datetime.now(UTC)
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_project_scopes),
            [
                {
                    "project_id": PROJECT_A,
                    "kind": "domain_suffix",
                    "value": "target.example",
                    "source": "operator",
                    "created_at": now,
                },
                {
                    "project_id": PROJECT_A,
                    "kind": "exclude",
                    "value": "billing.target.example",
                    "source": "operator",
                    "created_at": now,
                },
                {
                    "project_id": PROJECT_A,
                    "kind": "asset_override",
                    "value": "a_111:out_of_scope:manual",
                    "source": "user",
                    "created_at": now,
                },
                {
                    "project_id": PROJECT_B,
                    "kind": "domain_suffix",
                    "value": "other.example",
                    "source": "operator",
                    "created_at": now,
                },
                {
                    "project_id": PROJECT_B,
                    "kind": "exclude",
                    "value": "private.other.example",
                    "source": "operator",
                    "created_at": now,
                },
            ],
        )

    with engine.begin() as conn:
        repo.delete_project(conn, PROJECT_A)

    with engine.connect() as conn:
        rows_a = (
            conn.execute(
                select(t.investigation_project_scopes).where(
                    t.investigation_project_scopes.c.project_id == PROJECT_A
                )
            )
            .mappings()
            .all()
        )
        rows_b = (
            conn.execute(
                select(t.investigation_project_scopes)
                .where(t.investigation_project_scopes.c.project_id == PROJECT_B)
                .order_by(t.investigation_project_scopes.c.pk_id)
            )
            .mappings()
            .all()
        )

    assert rows_a == []
    assert [(r["kind"], r["value"]) for r in rows_b] == [
        ("domain_suffix", "other.example"),
        ("exclude", "private.other.example"),
    ]


def test_delete_project_rollback_restores_project_scopes(engine):
    now = datetime.now(UTC)
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_project_scopes),
            [
                {
                    "project_id": PROJECT_A,
                    "kind": "domain_suffix",
                    "value": "target.example",
                    "source": "operator",
                    "created_at": now,
                },
                {
                    "project_id": PROJECT_A,
                    "kind": "cidr",
                    "value": "192.0.2.0/24",
                    "source": "operator",
                    "created_at": now,
                },
            ],
        )

    with pytest.raises(RuntimeError, match="simulated crash"):
        with engine.begin() as conn:
            repo.delete_project(conn, PROJECT_A)
            # Inside the uncommitted transaction, rows are deleted.
            remaining_in_tx = conn.execute(
                select(t.investigation_project_scopes).where(
                    t.investigation_project_scopes.c.project_id == PROJECT_A
                )
            ).all()
            assert remaining_in_tx == []
            raise RuntimeError("simulated crash after delete_project")

    # After rollback, all investigation_project_scopes rows are cleanly restored.
    with engine.connect() as conn:
        restored = (
            conn.execute(
                select(t.investigation_project_scopes)
                .where(t.investigation_project_scopes.c.project_id == PROJECT_A)
                .order_by(t.investigation_project_scopes.c.pk_id)
            )
            .mappings()
            .all()
        )
    assert [(r["kind"], r["value"]) for r in restored] == [
        ("domain_suffix", "target.example"),
        ("cidr", "192.0.2.0/24"),
    ]


# ---------------------------------------------------------------------------
# Item 6.3: PUT /assets/{asset_id}/scope lock, asset_revision, policy publish
# ---------------------------------------------------------------------------


def test_override_asset_scope_locks_project_bumps_revision_republishes_and_enforces(
    engine, tmp_path, monkeypatch
):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    now = datetime.now(UTC)

    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_project_scopes),
            [
                {
                    "project_id": PROJECT_A,
                    "kind": "domain_suffix",
                    "value": "target.example",
                    "source": "operator",
                    "created_at": now,
                },
                {
                    "project_id": PROJECT_A,
                    "kind": "cidr",
                    "value": "192.0.2.0/24",
                    "source": "operator",
                    "created_at": now,
                },
            ],
        )
        obs = asset_service.record_observations(
            conn,
            _dast_project(PROJECT_A),
            _worker_run("seed"),
            1,
            {
                "observations": [
                    {
                        "client_ref": "dom-billing",
                        "kind": "domain",
                        "target": "billing.target.example",
                        "summary": "billing subdomain",
                    },
                    {
                        "client_ref": "ip-excluded",
                        "kind": "ip",
                        "target": "192.0.2.50",
                        "summary": "internal billing host ip",
                    },
                    {
                        "client_ref": "origin-admin",
                        "kind": "web_origin",
                        "target": "https://admin.target.example",
                        "summary": "admin origin",
                    },
                    {
                        "client_ref": "ep-legacy",
                        "kind": "endpoint",
                        "target": "https://app.target.example/legacy",
                        "method": "GET",
                        "summary": "single legacy endpoint",
                    },
                ]
            },
        )

    ids_by_ref = {item["client_ref"]: item["asset_id"] for item in obs["items"]}
    billing_id = ids_by_ref["dom-billing"]
    ip_id = ids_by_ref["ip-excluded"]
    admin_origin_id = ids_by_ref["origin-admin"]
    legacy_ep_id = ids_by_ref["ep-legacy"]

    database = _SQLiteDatabase(engine)
    real_projects = ProjectService(database, scenarios=None)
    mutation_calls: list[tuple[str, str | None]] = []

    class TrackingProjects:
        @contextmanager
        def mutation(self, project_id, *, project_type=None, capability=None):
            mutation_calls.append((project_id, capability))
            with real_projects.mutation(
                project_id, project_type=project_type, capability=capability
            ) as pair:
                yield pair

    app = FastAPI()
    install_errors(app)
    app.include_router(asset_routes.router)
    app.dependency_overrides[services] = lambda: SimpleNamespace(
        database=database, projects=TrackingProjects()
    )
    client = TestClient(app)

    def current_revision() -> int:
        with engine.connect() as conn:
            return asset_service.revision(conn, PROJECT_A)

    rev0 = current_revision()
    se = _load_scope_enforcer()
    policy_path = tmp_path / pe.SCOPE_POLICY_FILE

    # 1. Override domain asset to out_of_scope -> lock acquired, revision bumped, gateway blocks it
    resp = client.put(
        f"/api/projects/{PROJECT_A}/assets/{billing_id}/scope",
        json={"status": "out_of_scope", "reason": "billing system is out of scope"},
    )
    assert resp.status_code == 200
    assert resp.json() == {"asset_id": billing_id, "scope_status": "out_of_scope"}
    assert mutation_calls == [(PROJECT_A, "asset_inventory")]
    assert current_revision() == rev0 + 1
    assert policy_path.is_file()

    disk = json.loads(policy_path.read_text())
    assert "billing.target.example" in disk["projects"][PROJECT_A]["out_of_scope_domains"]

    evaluator = se.PolicyEvaluator.from_file(policy_path)
    dec_billing = evaluator.evaluate(PROJECT_A, "billing.target.example", path="/pay")
    assert dec_billing.allowed is False
    assert dec_billing.reason == "out_of_scope"
    assert evaluator.evaluate(PROJECT_A, "app.target.example", path="/").allowed is True

    # 2. Override IP asset to out_of_scope -> added to out_of_scope_cidrs and blocked by gateway
    resp = client.put(
        f"/api/projects/{PROJECT_A}/assets/{ip_id}/scope",
        json={"status": "out_of_scope", "reason": "production DB host"},
    )
    assert resp.status_code == 200
    assert current_revision() == rev0 + 2

    disk = json.loads(policy_path.read_text())
    assert "192.0.2.50/32" in disk["projects"][PROJECT_A]["out_of_scope_cidrs"]

    evaluator = se.PolicyEvaluator.from_file(policy_path)
    dec_ip = evaluator.evaluate(PROJECT_A, "192.0.2.50", path="/")
    assert dec_ip.allowed is False
    assert dec_ip.reason == "out_of_scope"
    assert evaluator.evaluate(PROJECT_A, "192.0.2.51", path="/").allowed is True

    # 3. Override web_origin asset to out_of_scope -> host added to out_of_scope_domains
    resp = client.put(
        f"/api/projects/{PROJECT_A}/assets/{admin_origin_id}/scope",
        json={"status": "out_of_scope", "reason": "admin portal excluded"},
    )
    assert resp.status_code == 200
    assert current_revision() == rev0 + 3

    evaluator = se.PolicyEvaluator.from_file(policy_path)
    dec_admin = evaluator.evaluate(PROJECT_A, "admin.target.example", path="/login")
    assert dec_admin.allowed is False
    assert dec_admin.reason == "out_of_scope"

    # 4. Overriding a single endpoint to out_of_scope must NOT ban its entire parent host
    resp = client.put(
        f"/api/projects/{PROJECT_A}/assets/{legacy_ep_id}/scope",
        json={"status": "out_of_scope", "reason": "legacy route only"},
    )
    assert resp.status_code == 200
    assert current_revision() == rev0 + 4

    disk = json.loads(policy_path.read_text())
    assert "app.target.example" not in disk["projects"][PROJECT_A]["out_of_scope_domains"]
    evaluator = se.PolicyEvaluator.from_file(policy_path)
    assert evaluator.evaluate(PROJECT_A, "app.target.example", path="/api").allowed is True

    # 5. Overriding billing.target.example back to in_scope removes it from out_of_scope_domains
    resp = client.put(
        f"/api/projects/{PROJECT_A}/assets/{billing_id}/scope",
        json={"status": "in_scope", "reason": "customer authorized billing tests"},
    )
    assert resp.status_code == 200
    assert current_revision() == rev0 + 5
    assert len(mutation_calls) == 5

    disk = json.loads(policy_path.read_text())
    assert "billing.target.example" not in disk["projects"][PROJECT_A]["out_of_scope_domains"]
    evaluator = se.PolicyEvaluator.from_file(policy_path)
    assert evaluator.evaluate(PROJECT_A, "billing.target.example", path="/pay").allowed is True
