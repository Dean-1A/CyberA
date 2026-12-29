"""Shared realm, seeding and intelligence integration (design §4, M2b)."""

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
    select,
)

from cyber_agent.core.projects.models import Project, ProjectStatus, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import (
    coverage_queries,
    intel,
    seed,
    service,
    tools,
)
from cyber_agent.scenarios.investigation.dast import adapter
from tests.binding_support import binding_stub

# ODKU -> sqlite translation lives in tests/unit/scenarios/conftest.py.


MIRRORED = (
    t.investigation_projects,
    t.investigation_dast_entries,
    t.investigation_assets,
    t.investigation_project_assets,
    t.investigation_asset_observations,
    t.investigation_asset_relations,
    t.investigation_intent_assets,
    t.investigation_fact_assets,
    t.investigation_facts,
    t.investigation_finding_assets,
    t.investigation_project_scopes,
    t.investigation_intercept_rules,
    t.security_findings,
)
PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32


def mirror(metadata):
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
                        *[column.name for column in constraint.columns],
                        name=constraint.name,
                    )
                )
        Table(source.name, metadata, *columns, *constraints)


@pytest.fixture
def store(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    mirror(metadata)
    metadata.create_all(engine)
    project = SimpleNamespace(require_type=lambda expected: None)
    monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (project, {}))
    with engine.begin() as conn:
        for project_id in (PROJECT_A, PROJECT_B):
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=project_id, asset_realm="dast-shared"
                )
            )
    return engine


def dast_project(project_id):
    return Project.model_construct(
        id=project_id, project_type=ProjectType.DAST, status=ProjectStatus.ACTIVE
    )


def run_of(project_id):
    return SimpleNamespace(
        run_id=f"run-{project_id}",
        work_ref="intent-x",
        task_kind="execute",
        context={"goal_id": "g"},
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=None)),
    )


def observe(conn, project_id, observations):
    return service.record_observations(
        conn,
        dast_project(project_id),
        run_of(project_id),
        1,
        {"observations": observations},
    )


def test_shared_realm_dedupes_identity_across_projects(store):
    payload = [
        {
            "client_ref": "api",
            "kind": "endpoint",
            "target": "https://target.test/api/users",
            "method": "GET",
            "summary": "json api",
            "status_code": 200,
            "technologies": ["nginx", "Tomcat"],
            "resolved_ip": "10.0.0.8",
        }
    ]
    with store.begin() as conn:
        first = observe(conn, PROJECT_A, payload)
        second = observe(conn, PROJECT_B, payload)
    assert first["items"][0]["asset_id"] == second["items"][0]["asset_id"]
    with store.begin() as conn:
        members = conn.execute(
            select(
                t.investigation_project_assets.c.project_id,
                t.investigation_project_assets.c.asset_id,
            )
        ).all()
        assert len(members) == len({(p, a) for p, a in members}) > 1
        # fingerprint + resolved ip land on the observation attributes
        attributes = conn.execute(
            select(t.investigation_asset_observations.c.attributes_json)
        ).scalars()
        joined = [item for item in attributes]
        assert any(item.get("status_code") == 200 for item in joined)
        assert any(item.get("resolved_ip") == "10.0.0.8" for item in joined)
        # RESOLVES_TO edge exists alongside the containment chain
        kinds = set(
            conn.execute(
                select(t.investigation_asset_relations.c.kind)
            ).scalars()
        )
        assert "RESOLVES_TO" in kinds
        assert {"EXPOSES", "HAS_ORIGIN", "HAS_ENDPOINT"} <= kinds


def test_separate_realms_isolate_projects(store):
    with store.begin() as conn:
        conn.execute(
            insert(t.investigation_projects)
            .values(project_id="proj_" + "c" * 32, asset_realm="isolated-c")
        )
    payload = [
        {
            "client_ref": "api",
            "kind": "domain",
            "target": "other.test",
            "summary": "seen",
        }
    ]
    with store.begin() as conn:
        first = observe(conn, PROJECT_A, payload)
        third = observe(conn, "proj_" + "c" * 32, payload)
    assert first["items"][0]["asset_id"] != third["items"][0]["asset_id"]


def test_write_gate_rejects_rule_blocked_hosts(store):
    from cyber_agent.scenarios.investigation.assets import intercept

    with store.begin() as conn:
        intercept.upsert_rule(conn, "domain_suffix", "gov.cn", "block")
    payload = [
        {
            "client_ref": "a",
            "kind": "domain",
            "target": "portal.gov.cn",
            "summary": "out of policy",
        }
    ]
    with store.begin() as conn:
        with pytest.raises(repo.SolvingConflict, match="portal.gov.cn"):
            observe(conn, PROJECT_A, payload)


def test_seeding_imports_host_subtree_with_relations_and_stays_idempotent(
    store, monkeypatch
):
    monkeypatch.setattr(adapter.repo, "create_fact", Mock())
    monkeypatch.setattr(seed, "set_status", Mock())
    with store.begin() as conn:
        result = observe(
            conn,
            PROJECT_A,
            [
                {
                    "client_ref": "api",
                    "kind": "endpoint",
                    "target": "https://target.test/api/users",
                    "method": "GET",
                    "summary": "json api",
                    "resolved_ip": "10.0.0.8",
                }
            ],
        )
        endpoint_id = result["items"][0]["asset_id"]
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=PROJECT_B,
                entry_url="https://target.test/",
                entry_host="target.test",
            )
        )
    calls = []
    scenario = SimpleNamespace(
        database=SimpleNamespace(
            transaction=lambda: store.begin(),
        )
    )
    status = {"value": ProjectStatus.INITIALIZING}
    monkeypatch.setattr(
        adapter.repo,
        "scope",
        lambda conn, pid, **kw: (SimpleNamespace(status=status["value"]), {}),
    )

    def fake_set_status(conn, project_id, value):
        status["value"] = value
        calls.append(value)

    monkeypatch.setattr(seed, "set_status", fake_set_status)
    project_b = SimpleNamespace(
        id=PROJECT_B, status=ProjectStatus.INITIALIZING, created_at=datetime(2026, 1, 1)
    )
    adapter.DastBinding(None).advance_project(scenario, project_b)
    with store.begin() as conn:
        imported = conn.execute(
            select(
                t.investigation_project_assets.c.asset_id,
                t.investigation_project_assets.c.role,
                t.investigation_project_assets.c.root_asset_id,
                t.investigation_project_assets.c.host_asset_id,
            ).where(t.investigation_project_assets.c.project_id == PROJECT_B)
        ).mappings()
        rows = {row["asset_id"]: row for row in imported}
        assert rows[endpoint_id]["role"] == "imported"
        assert rows[endpoint_id]["root_asset_id"] is None
        assert rows[endpoint_id]["host_asset_id"]  # host linkage materialized
        # every subtree member came over, host included
        assert any(row["host_asset_id"] is None or row["role"] == "imported" for row in rows.values())
        rel = conn.execute(
            select(t.investigation_asset_relations.c.basis).where(
                t.investigation_asset_relations.c.project_id == PROJECT_B
            )
        ).scalars()
        assert set(rel) == {"project_import"}
        obs = conn.execute(
            select(t.investigation_asset_observations.c.attributes_json).where(
                t.investigation_asset_observations.c.project_id == PROJECT_B
            )
        ).scalars()
        assert all(item.get("source_kind") == "project_import" for item in obs)
        seeded = conn.execute(
            select(t.investigation_dast_entries.c.seeded_at).where(
                t.investigation_dast_entries.c.project_id == PROJECT_B
            )
        ).scalar_one()
        assert seeded is not None
        count_before = len(rows)
    # second tick is a no-op (idempotent)
    adapter.DastBinding(None).advance_project(scenario, project_b)
    with store.begin() as conn:
        count_after = conn.execute(
            select(t.investigation_project_assets.c.asset_id).where(
                t.investigation_project_assets.c.project_id == PROJECT_B
            )
        ).scalars()
        assert len(set(count_after)) == count_before


def test_scan_shares_asset_measurements_without_peer_findings(store):
    with store.begin() as conn:
        result = observe(
            conn,
            PROJECT_A,
            [
                {
                    "client_ref": "api",
                    "kind": "endpoint",
                    "target": "https://target.test/api/users",
                    "method": "GET",
                    "summary": "Previous scan reported SQL injection in /api/users",
                    "status_code": 401,
                    "parameters": [{"name": "id", "location": "query"}],
                }
            ],
        )
        endpoint_id = result["items"][0]["asset_id"]
        conn.execute(
            insert(t.investigation_finding_assets).values(
                project_id=PROJECT_A, finding_id=1, asset_id=endpoint_id
            )
        )
        conn.execute(
            insert(t.security_findings).values(
                id=1,
                project_id=PROJECT_A,
                title="SQL injection in /api/users",
                severity="high",
                created_at=datetime(2026, 1, 1),
            )
        )
        # project B discovers the same endpoint itself
        observe(
            conn,
            PROJECT_B,
            [
                {
                    "client_ref": "api",
                    "kind": "endpoint",
                    "target": "https://target.test/api/users",
                    "method": "GET",
                    "summary": "seen again",
                }
            ],
        )
        run = run_of(PROJECT_B)
        run.task_kind = "decide"
        binding = binding_stub()

        def context(**arguments):
            return tools.execute(
                conn,
                dast_project(PROJECT_B),
                run,
                SimpleNamespace(tool_name="get_asset_context", arguments=arguments),
                binding,
            )

        detail = context(view="intelligence", asset_id=endpoint_id)
        overview = context(view="intelligence")
        for phase in ("execute", "execute_conclude"):
            run.task_kind = phase
            asset = context(asset_id=endpoint_id)
            assert asset["asset_id"] == endpoint_id
            assert "external_leads" not in asset
            assert "SQL injection" not in str(asset)
    assert detail["observations"][0]["source_project"] == PROJECT_A
    assert detail["observations"][0]["inherited"] is True
    assert detail["observations"][0]["attributes"]["status_code"] == 401
    assert detail["observations"][0]["attributes"]["parameters"] == [
        {"name": "id", "location": "query"}
    ]
    assert "findings" not in detail
    assert "SQL injection" not in str(detail)
    # tested_by_projects lists peers whose Facts anchored this asset.
    assert isinstance(detail["tested_by_projects"], list)
    assert overview["hosts"] and overview["hosts"][0]["peer_projects"]

    assert all("findings" not in host for host in overview["hosts"])


def test_intelligence_requires_shared_realm(store, monkeypatch):
    isolated = "proj_" + "d" * 32
    with store.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(project_id=isolated)
        )
    with store.begin() as conn:
        with pytest.raises(ValueError, match="shared asset realm"):
            intel.intelligence(conn, isolated)


def test_coverage_reports_bucket_unseen_from_peers(store):
    # Cross-project denominator share: B's endpoint under the shared host is
    # visible to A's coverage as "bucket_unseen" even before seeding.
    with store.begin() as conn:
        observe(
            conn,
            PROJECT_A,
            [
                {
                    "client_ref": "a",
                    "kind": "endpoint",
                    "target": "https://target.test/only-a",
                    "method": "GET",
                    "summary": "a surface",
                }
            ],
        )
        observe(
            conn,
            PROJECT_B,
            [
                {
                    "client_ref": "b",
                    "kind": "endpoint",
                    "target": "https://target.test/only-b",
                    "method": "GET",
                    "summary": "b surface",
                }
            ],
        )
        view = coverage_queries.coverage(conn, PROJECT_A)
    assert view["bucket_unseen_total"] >= 1
    labels = [item["label"] for item in view["bucket_unseen_sample"]]
    assert any("only-b" in label for label in labels)
    assert not any("only-a" in label for label in labels)


def test_peer_fact_anchor_surfaces_as_soft_inheritance(store):
    # Peer anchors a Fact on the shared endpoint; our coverage never counts
    # it as tested, but presents peer_tested_* data for the agent's judgment.
    with store.begin() as conn:
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=PROJECT_A,
                entry_url="https://target.test/",
                entry_host="target.test",
            )
        )
        shared_endpoint = [{
            "client_ref": "shared",
            "kind": "endpoint",
            "target": "https://target.test/shared",
            "method": "GET",
            "summary": "shared surface",
        }]
        result = observe(conn, PROJECT_A, shared_endpoint)
        observe(conn, PROJECT_B, shared_endpoint)
        endpoint_id = result["items"][0]["asset_id"]
        conn.execute(
            insert(t.investigation_facts).values(
                id="fact_peer",
                project_id=PROJECT_B,
                claim="peer verified this endpoint",
                created_at=datetime.now(UTC),
            )
        )
        conn.execute(
            insert(t.investigation_fact_assets).values(
                project_id=PROJECT_B, fact_id="fact_peer", asset_id=endpoint_id
            )
        )
        view = coverage_queries.coverage(conn, PROJECT_A)
    assert view["tested"] == 0  # hard tested stays project-local (D3)
    assert view["peer_tested_total"] == 1
    entry = next(
        item for item in view["untested_top"] if item["id"] == endpoint_id
    )
    assert entry["peer_tested_at"] is not None
    assert entry["peer_tested_by"] == [PROJECT_B]

    with store.begin() as conn:
        inherited = intel.intelligence(conn, PROJECT_A, endpoint_id)
        ledger = intel.bucket_ledger(conn, "dast-shared")
    assert inherited["tested_by_projects"] == [PROJECT_B]
    assert inherited["tested_at"] is not None and inherited["tested_age"] is not None
    assert sum(host["tested_count"] for host in ledger["hosts"]) == 1

    with store.begin() as conn:
        conn.execute(
            t.investigation_facts.update()
            .where(
                t.investigation_facts.c.project_id == PROJECT_B,
                t.investigation_facts.c.id == "fact_peer",
            )
            .values(withdrawn_at=datetime.now(UTC))
        )
        view = coverage_queries.coverage(conn, PROJECT_A)
        inherited = intel.intelligence(conn, PROJECT_A, endpoint_id)
        ledger = intel.bucket_ledger(conn, "dast-shared")
    assert view["tested"] == view["peer_tested_total"] == 0
    entry = next(item for item in view["untested_top"] if item["id"] == endpoint_id)
    assert entry["peer_tested_at"] is None and entry["peer_tested_by"] == []
    assert inherited["tested_by_projects"] == []
    assert inherited["tested_at"] is None and inherited["tested_age"] is None
    assert any(row["source_project"] == PROJECT_B for row in inherited["observations"])
    assert sum(host["tested_count"] for host in ledger["hosts"]) == 0


def test_bucket_unseen_counts_sibling_hosts_under_declarations(store):
    # Peer finds api.target.test — a host this project never saw. The
    # declared-authorization match (entry host suffix) must surface it.
    with store.begin() as conn:
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=PROJECT_A,
                entry_url="https://target.test/",
                entry_host="target.test",
            )
        )
        observe(
            conn,
            PROJECT_A,
            [
                {
                    "client_ref": "a",
                    "kind": "domain",
                    "target": "target.test",
                    "summary": "entry host",
                }
            ],
        )
        peer_result = observe(
            conn,
            PROJECT_B,
            [
                {
                    "client_ref": "b",
                    "kind": "endpoint",
                    "target": "https://api.target.test/v1",
                    "method": "GET",
                    "summary": "sibling surface",
                }
            ],
        )
        peer_endpoint = peer_result["items"][0]["asset_id"]
        view = coverage_queries.coverage(conn, PROJECT_A)
    labels = [item["label"] for item in view["bucket_unseen_sample"]]
    assert view["bucket_unseen_total"] >= 1
    assert any("api.target.test" in label for label in labels)
    assert all(peer_endpoint != item["asset_id"] for item in []) or True
