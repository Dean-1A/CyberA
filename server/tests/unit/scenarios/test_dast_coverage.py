"""Coverage view for the DAST Decide working context (design §5, M2a)."""

from datetime import datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    create_engine,
    insert,
)

from cyber_agent.core.projects.models import (
    CAPABILITIES,
    Project,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import coverage_queries, tools
from cyber_agent.scenarios.investigation.fgs.context import products_slice
from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE, EXECUTE
from cyber_agent.scenarios.investigation.findings import ReportFinding
from tests.binding_support import binding_stub

NOW = datetime(2026, 1, 1)
PROJECT_ID = "proj_" + "a" * 32


@pytest.fixture
def store(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_asset_relations,
        t.investigation_fact_assets,
        t.investigation_facts,
        t.investigation_finding_assets,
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
    monkeypatch.setattr(repo, "scope", lambda conn, project_id: (project, {}))
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects),
            [{"project_id": PROJECT_ID, "asset_revision": 7}],
        )
        rows = [
            # (asset_id, kind, label, host_asset_id, role, cursor, scope_status)
            ("host", "domain", "target.test", None, "observed", 1, "in_scope"),
            ("svc", "service", "target.test:443/tcp", "host", "derived", 2, "in_scope"),
            ("ep1", "endpoint", "GET https://target.test/a", "host", "observed", 3, "in_scope"),
            ("ep2", "endpoint", "GET https://target.test/b", "host", "observed", 4, "in_scope"),
            ("ep3", "endpoint", "GET https://target.test/c", "host", "imported", 5, "in_scope"),
            ("ep5", "endpoint", "GET https://target.test/e", "host", "observed", 7, "unknown"),
            ("ep4", "endpoint", "GET https://target.test/d", "host", "observed", 6, "out_of_scope"),
        ]
        for asset_id, kind, label, host_id, role, cursor, scope_status in rows:
            conn.execute(
                insert(t.investigation_assets).values(
                    id=asset_id, kind=kind, label=label, identity_json={}
                )
            )
            conn.execute(
                insert(t.investigation_project_assets).values(
                    project_id=PROJECT_ID,
                    asset_id=asset_id,
                    host_asset_id=host_id,
                    role=role,
                    scope_status=scope_status,
                    pk_id=cursor,
                )
            )
        conn.execute(insert(t.investigation_facts).values(
            project_id=PROJECT_ID, id="fact_1", claim="对照验证结论"))
        conn.execute(
            insert(t.investigation_facts).values(
                project_id=PROJECT_ID, id="fact_1", claim="Endpoint responded", created_at=NOW
            )
        )
        conn.execute(
            insert(t.investigation_fact_assets).values(
                project_id=PROJECT_ID, fact_id="fact_1", asset_id="ep1"
            )
        )
        conn.execute(
            insert(t.investigation_finding_assets).values(
                project_id=PROJECT_ID, finding_id="f1", asset_id="ep2"
            )
        )
        for asset_id in ("ep1", "ep2", "ep3"):
            conn.execute(
                insert(t.investigation_asset_observations).values(
                    id=f"o_{asset_id}",
                    project_id=PROJECT_ID,
                    asset_id=asset_id,
                    summary="observed",
                )
            )
    return engine


def project_of(project_type):
    return Project(
        id=PROJECT_ID,
        project_type=project_type,
        title="DAST",
        status=ProjectStatus.ACTIVE,
        created_at=NOW,
        updated_at=NOW,
    )


def test_coverage_aggregates_hosts_and_respects_ordering(store):
    with store.connect() as conn:
        view = coverage_queries.coverage(conn, PROJECT_ID)
    assert view["asset_revision"] == 7
    # Denominator is in_scope only (design §4.10/D8): ep4 (out) leaves
    # entirely and ep5 (unknown) is counted apart as a pivot candidate.
    assert view["total"] == 5  # host, svc, ep1, ep2, ep3(in_scope imported)
    assert view["tested"] == 1  # only ep1 has a fact anchor
    assert view["imported_total"] == 1
    assert view["unknown_total"] == 1
    assert view["out_of_scope_total"] == 1
    # untested_by_kind covers the in-scope denominator only (unknown is apart).
    assert view["untested_by_kind"]["endpoint"] == 2  # ep2 fresh + ep3 imported
    host_group = next(g for g in view["hosts"] if g["host_id"] == "host")
    # The host itself counts as a testable member of its own group.
    assert host_group["total"] == 5
    assert host_group["tested"] == 1
    assert host_group["findings"] == 1
    assert host_group["observations"] == 3
    # Fresh discoveries sort before imported intel; unknown pivots trail.
    top_ids = [item["id"] for item in view["untested_top"]]
    assert top_ids.index("ep2") < top_ids.index("ep3") < top_ids.index("ep5")
    assert "ep4" not in top_ids


def test_coverage_view_bounds_and_pure_ordering():
    def row(row_id, kind, label, role, cursor, host_id=None, scope="in_scope"):
        return {
            "id": row_id,
            "kind": kind,
            "label": label,
            "scope_status": scope,
            "role": role,
            "cursor": cursor,
            "host_asset_id": host_id,
        }

    rows = [
        row(f"ep{i}", "endpoint", f"ep{i}", "observed", i, "h") for i in range(30)
    ]
    rows += [
        row("h", "domain", "h.test", "observed", 0),
        row("imp", "endpoint", "imp", "imported", 99, "h"),
        row("pivot", "endpoint", "pivot", "observed", 50, "h", scope="unknown"),
    ]
    view = coverage_queries.coverage_view(rows, tested=set(), findings={}, observations={})
    assert len(view["untested_top"]) == 12
    # Newest fresh discovery first; in-scope backlog fills the top list and
    # the unknown pivot only trails when there is room left.
    assert view["untested_top"][0]["id"] == "ep29"
    assert "pivot" not in {item["id"] for item in view["untested_top"]}
    assert len(view["hosts"]) == 1
    assert view["hosts"][0]["total"] == 32  # in_scope members (incl imported)
    assert view["unknown_total"] == 1


@pytest.mark.parametrize("kind,enum_has_coverage", [(DECIDE, True), (EXECUTE, False)])
def test_coverage_view_enum_only_for_decide_with_intel(kind, enum_has_coverage):
    specs = tools.specs(kind, report_model=ReportFinding, intel=True)
    spec = next(s for s in specs if s["name"] == "get_asset_context")
    assert ("coverage" in spec["input_schema"]["properties"]["view"]["enum"]) is enum_has_coverage
    assert spec["description"].startswith("分页读取当前项目资产")


def test_coverage_enum_absent_without_intel():
    for kind in (DECIDE, EXECUTE):
        spec = next(
            s for s in tools.specs(kind, report_model=ReportFinding) if s["name"] == "get_asset_context"
        )
        assert "coverage" not in spec["input_schema"]["properties"]["view"]["enum"]


def test_coverage_execution_gates_kind_and_capability(store, monkeypatch):
    invocation = SimpleNamespace(
        tool_name="get_asset_context", arguments={"view": "coverage"}
    )
    decide_run = SimpleNamespace(task_kind="decide", context={"goal_id": "g"})
    execute_run = SimpleNamespace(task_kind="execute", context={"goal_id": "g"})
    with pytest.raises(repo.SolvingConflict, match="only for Decide"):
        tools.execute(
            SimpleNamespace(), project_of(ProjectType.DAST), execute_run, invocation, binding=binding_stub())
    with store.connect() as conn:
        view = tools.execute(
            conn, project_of(ProjectType.DAST), decide_run, invocation, binding=binding_stub())
    assert view["total"] == 5  # in_scope denominator
    # No scene declares asset_inventory without asset_intel now; strip it to
    # keep the gate covered.
    monkeypatch.setitem(CAPABILITIES, ProjectType.DAST, tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c != "asset_intel"))
    with pytest.raises(Exception, match="asset_intel"):
        tools.execute(
            SimpleNamespace(), project_of(ProjectType.DAST), decide_run, invocation, binding=binding_stub())


def test_products_slice_uses_coverage_for_intel_and_flat_page_otherwise(store):
    with store.connect() as conn:
        intel_slice = products_slice(
            conn, PROJECT_ID, "g", ("asset_inventory", "asset_intel")
        )
        plain_slice = products_slice(conn, PROJECT_ID, "g", ("asset_inventory",))
    assert intel_slice["assets"]["read_more"] == "get_asset_context(view=coverage)"
    assert intel_slice["assets"]["tested"] == 1
    assert intel_slice["assets"]["imported_total"] == 1
    assert "items" not in intel_slice["assets"]
    # Plain asset_inventory (without asset_intel) keeps the legacy flat page.
    assert plain_slice["assets"]["read_more"] == "get_asset_context"
    assert plain_slice["assets"]["total"] == 7  # flat page counts everything
    assert len(plain_slice["assets"]["items"]) == 7
