"""Versioned project policy engine & gateway policy publisher unit tests."""

import importlib.util
import json
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    insert,
    select,
    update,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.core.errors import InvalidInput, ResourceMissing
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import policy_engine as pe

PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32
PROJECT_C = "proj_" + "c" * 32

MIRRORED = (
    t.investigation_projects,
    t.investigation_project_policies,
    t.investigation_project_scopes,
    t.investigation_dast_entries,
    t.investigation_intercept_rules,
)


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
    metadata.create_all(eng)
    with eng.begin() as conn:
        conn.execute(
            insert(t.investigation_projects),
            [
                {
                    "project_id": PROJECT_A,
                    "phase": "solving",
                    "policy_version": 1,
                    "token_budget_limit": None,
                    "capability_flags_json": None,
                },
                {
                    "project_id": PROJECT_B,
                    "phase": "solving",
                    "policy_version": 1,
                    "token_budget_limit": None,
                    "capability_flags_json": None,
                },
            ],
        )
    yield eng
    eng.dispose()


def test_save_policy_increments_version_stores_immutable_history_and_updates_project(engine):
    spec_v1 = pe.ProjectPolicySpec(
        in_scope_domains=["App.Target.Example.", "api.target.example"],
        in_scope_cidrs=["192.0.2.5/24"],
        out_of_scope_domains=["billing.target.example"],
        forbidden_paths=["/admin/destroy"],
        token_budget_limit=500_000,
        wall_clock_limit_seconds=3600,
    )
    spec_v2 = pe.ProjectPolicySpec(
        in_scope_domains=["target.example"],
        forbidden_paths=["/admin/destroy", r"^/internal/.*"],
        write_protection_paths=["/logout", "/password"],
        min_poe_for_verified=3,
        default_redacted_delivery=False,
        token_budget_limit=750_000,
        token_warn_ratio=0.75,
        wall_clock_limit_seconds=7200,
    )

    with engine.begin() as conn:
        assert pe.current_policy(conn, PROJECT_A) is None
        assert pe.policy_history(conn, PROJECT_A) == []

        r1 = pe.save_policy(conn, PROJECT_A, spec_v1, created_by="alice")
        assert r1.version == 1
        assert r1.created_by == "alice"
        assert r1.policy.in_scope_domains == ["api.target.example", "app.target.example"]
        assert r1.policy.in_scope_cidrs == ["192.0.2.0/24"]
        assert pe.verify_policy_integrity(r1) is True

        r2 = pe.save_policy(conn, PROJECT_A, spec_v2, created_by="bob")
        assert r2.version == 2
        assert r2.created_by == "bob"
        assert r2.policy_sha256 != r1.policy_sha256
        assert pe.verify_policy_integrity(r2) is True

        latest = pe.current_policy(conn, PROJECT_A)
        assert latest is not None
        assert latest.version == 2
        assert latest.policy.min_poe_for_verified == 3
        assert latest.policy.token_budget_limit == 750_000

        history = pe.policy_history(conn, PROJECT_A)
        assert [row.version for row in history] == [2, 1]
        assert history[1].policy.in_scope_domains == ["api.target.example", "app.target.example"]
        assert history[1].policy_sha256 == r1.policy_sha256

        proj = conn.execute(
            select(
                t.investigation_projects.c.policy_version,
                t.investigation_projects.c.token_budget_limit,
            ).where(t.investigation_projects.c.project_id == PROJECT_A)
        ).mappings().one()
        assert proj["policy_version"] == 2
        assert proj["token_budget_limit"] == 750_000


def test_canonical_sha256_is_order_independent_and_detects_tampering(engine):
    spec_a = pe.ProjectPolicySpec(
        in_scope_domains=["b.example", "a.example"],
        in_scope_cidrs=["198.51.100.0/24", "192.0.2.0/24"],
    )
    spec_b = pe.ProjectPolicySpec(
        in_scope_domains=["A.EXAMPLE.", "b.example", "a.example"],
        in_scope_cidrs=["192.0.2.1/24", "198.51.100.99/24"],
    )
    assert pe.canonical_policy_sha256(spec_a) == pe.canonical_policy_sha256(spec_b)

    with engine.begin() as conn:
        saved = pe.save_policy(conn, PROJECT_A, spec_a)
        assert pe.verify_policy_integrity(saved) is True
        tampered = saved.model_copy(
            update={"policy": saved.policy.model_copy(update={"enforce_gateway_scope": False})}
        )
        assert pe.verify_policy_integrity(tampered) is False


def test_save_policy_validation_and_missing_project_errors(engine):
    with engine.begin() as conn:
        with pytest.raises(ResourceMissing):
            pe.save_policy(conn, PROJECT_C, pe.ProjectPolicySpec())

        with pytest.raises(InvalidInput):
            pe.save_policy(conn, PROJECT_A, pe.ProjectPolicySpec(), created_by="   ")

        with pytest.raises(InvalidInput):
            pe.save_policy(conn, PROJECT_A, {"in_scope_cidrs": ["not-a-cidr"]})

        with pytest.raises(InvalidInput):
            pe.save_policy(conn, PROJECT_A, {"forbidden_paths": ["[unclosed-regex"]})

        with pytest.raises(InvalidInput):
            pe.save_policy(conn, PROJECT_A, {"in_scope_domains": ["https://bad.example/path"]})


def test_republish_gateway_policies_combines_intercept_scopes_and_policies(engine, tmp_path):
    with engine.begin() as conn:
        now = utc_now()
        conn.execute(
            insert(t.investigation_intercept_rules),
            [
                {
                    "namespace": "default",
                    "kind": "domain_suffix",
                    "value": "corp.internal",
                    "action": "block",
                    "note": "block internal",
                    "created_at": now,
                },
                {
                    "namespace": "default",
                    "kind": "domain_suffix",
                    "value": "lab.corp.internal",
                    "action": "allow",
                    "note": "allow lab",
                    "created_at": now,
                },
                {
                    "namespace": "default",
                    "kind": "cidr",
                    "value": "169.254.169.254/32",
                    "action": "block",
                    "note": "metadata",
                    "created_at": now,
                },
            ],
        )
        conn.execute(
            insert(t.investigation_dast_entries),
            [
                {
                    "project_id": PROJECT_A,
                    "entry_url": "https://portal.target.example/",
                    "entry_host": "portal.target.example",
                    "seeded_at": now,
                },
                {
                    "project_id": PROJECT_B,
                    "entry_url": "http://198.51.100.10/",
                    "entry_host": "198.51.100.10",
                    "seeded_at": now,
                },
            ],
        )
        conn.execute(
            insert(t.investigation_project_scopes),
            [
                {
                    "project_id": PROJECT_A,
                    "kind": "domain_suffix",
                    "value": "api.target.example",
                    "source": "operator",
                    "created_at": now,
                },
                {
                    "project_id": PROJECT_A,
                    "kind": "exclude",
                    "value": "payments.target.example",
                    "source": "operator",
                    "created_at": now,
                },
            ],
        )
        pe.save_policy(
            conn,
            PROJECT_A,
            pe.ProjectPolicySpec(
                in_scope_domains=["admin.target.example"],
                out_of_scope_domains=["sso.target.example"],
                forbidden_paths=["/danger"],
                write_protection_paths=["/logout", "/password"],
            ),
        )

        payload = pe.republish_gateway_policies(conn, traffic_root=tmp_path)

    assert payload is not None
    policy_file = tmp_path / pe.SCOPE_POLICY_FILE
    assert policy_file.is_file()
    assert not list(tmp_path.glob(".*.tmp"))

    disk = json.loads(policy_file.read_text())
    assert disk == payload
    assert disk["intercept_rules"] == {
        "allow": {"domain_suffix": ["lab.corp.internal"], "cidr": []},
        "block": {"domain_suffix": ["corp.internal"], "cidr": ["169.254.169.254/32"]},
    }

    proj_a = disk["projects"][PROJECT_A]
    assert proj_a["policy_version"] == 1
    assert proj_a["enforce_scope"] is True
    assert proj_a["in_scope_domains"] == [
        "admin.target.example",
        "api.target.example",
        "portal.target.example",
    ]
    assert proj_a["out_of_scope_domains"] == [
        "payments.target.example",
        "sso.target.example",
    ]
    assert proj_a["forbidden_paths"] == ["/danger"]
    assert proj_a["write_protection_enabled"] is True
    assert proj_a["write_protection_paths"] == ["/logout", "/password"]

    # PROJECT_B has an IP entry_host and no explicit policy row yet
    proj_b = disk["projects"][PROJECT_B]
    assert proj_b["in_scope_cidrs"] == ["198.51.100.10/32"]
    assert proj_b["enforce_scope"] is True

    # Verify gateway ScopeEnforcer parses the exact file published by policy_engine
    gateway_dir = Path(__file__).resolve().parents[4] / "deploy/images/egress-gateway"
    sys.path.insert(0, str(gateway_dir))
    try:
        spec = importlib.util.spec_from_file_location(
            "scope_enforcer_ut", gateway_dir / "scope_enforcer.py"
        )
        enforcer_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(enforcer_mod)
    finally:
        sys.path.remove(str(gateway_dir))

    evaluator = enforcer_mod.PolicyEvaluator.from_file(policy_file)
    assert evaluator.evaluate(PROJECT_A, "portal.target.example", path="/home").allowed is True
    assert evaluator.evaluate(PROJECT_A, "payments.target.example", path="/").allowed is False
    assert evaluator.evaluate(PROJECT_A, "admin.target.example", path="/danger/wipe").reason == "forbidden_path"
    assert evaluator.evaluate(PROJECT_A, "admin.target.example", method="POST", path="/logout").reason == "write_protection"
    assert evaluator.evaluate(PROJECT_A, "169.254.169.254", path="/latest").reason == "intercept_blocked"
    assert evaluator.evaluate(PROJECT_B, "198.51.100.10", path="/").allowed is True
    assert evaluator.evaluate(PROJECT_B, "198.51.100.11", path="/").reason == "out_of_scope"


def test_republish_respects_policy_enforcement_capability_flag_rollback_and_database_wrapper(
    engine, tmp_path, monkeypatch
):
    with engine.begin() as conn:
        pe.save_policy(
            conn,
            PROJECT_A,
            pe.ProjectPolicySpec(
                in_scope_domains=["target.example"],
                forbidden_paths=["/danger"],
                write_protection_paths=["/logout"],
            ),
        )
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == PROJECT_A)
            .values(capability_flags_json={"policy_enforcement": False})
        )

    @contextmanager
    def connection():
        with engine.connect() as conn:
            yield conn

    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    payload = pe.republish_gateway_policies(SimpleNamespace(connection=connection))
    assert payload is not None
    proj_a = payload["projects"][PROJECT_A]
    assert proj_a["enforce_scope"] is False
    assert proj_a["forbidden_paths"] == []
    assert proj_a["write_protection_enabled"] is False
    assert proj_a["write_protection_paths"] == []


def test_republish_without_traffic_dir_is_noop(monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_TRAFFIC_DIR", raising=False)
    assert pe.republish_gateway_policies(SimpleNamespace(connection=None)) is None


def test_build_gateway_policy_payload_scopes_to_current_namespace():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    for source in (t.projects, *MIRRORED):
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
    metadata.create_all(eng)
    now = utc_now()
    with eng.begin() as conn:
        conn.info["cyber_agent_namespace"] = "ns_alpha"
        conn.execute(
            insert(t.projects),
            [
                {
                    "id": PROJECT_A,
                    "namespace": "ns_alpha",
                    "project_type": "dast",
                    "title": "Alpha Project",
                    "status": "active",
                    "execution_seconds": 0,
                    "created_at": now,
                    "updated_at": now,
                },
                {
                    "id": PROJECT_B,
                    "namespace": "ns_beta",
                    "project_type": "dast",
                    "title": "Beta Foreign Project",
                    "status": "active",
                    "execution_seconds": 0,
                    "created_at": now,
                    "updated_at": now,
                },
            ],
        )
        conn.execute(
            insert(t.investigation_projects),
            [
                {"project_id": PROJECT_A, "phase": "solving", "policy_version": 1},
                {"project_id": PROJECT_B, "phase": "solving", "policy_version": 1},
            ],
        )
        conn.execute(
            insert(t.investigation_dast_entries),
            [
                {
                    "project_id": PROJECT_A,
                    "entry_url": "https://alpha.example/",
                    "entry_host": "alpha.example",
                    "seeded_at": now,
                },
                {
                    "project_id": PROJECT_B,
                    "entry_url": "https://beta.example/",
                    "entry_host": "beta.example",
                    "seeded_at": now,
                },
            ],
        )
        payload = pe.build_gateway_policy_payload(conn)

    assert PROJECT_A in payload["projects"]
    assert PROJECT_B not in payload["projects"]
    eng.dispose()


def test_publish_json_concurrent_threads_do_not_collide(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from cyber_agent.scenarios.investigation import traffic

    target = tmp_path / pe.SCOPE_POLICY_FILE

    def _writer(idx: int) -> bool:
        return traffic.publish_json(target, {"seq": idx})

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_writer, range(40)))

    assert all(results)
    assert target.is_file()
    parsed = json.loads(target.read_text())
    assert isinstance(parsed["seq"], int)
    assert not list(tmp_path.glob(".*.tmp"))
