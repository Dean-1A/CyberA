"""Zero-finding convergence is its own explicit outcome, not a silent 'converged'."""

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
    select,
)

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import findings
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import risk_coverage
from cyber_agent.scenarios.investigation.dast import adapter

NOW = datetime(2026, 1, 1)


@pytest.fixture
def converged(monkeypatch):
    """Every earlier gate passes and exploration is saturated."""
    monkeypatch.setattr(adapter.repo, "validate_sources", lambda *a: None)
    monkeypatch.setattr(
        adapter.repo, "scope", lambda conn, pid: (None, {"active_goal_id": "g001"})
    )
    monkeypatch.setattr(adapter.repo, "rows", lambda *a: [])
    monkeypatch.setattr(adapter, "untested_target_assets", lambda *a: [])
    monkeypatch.setattr(adapter, "saturation_gaps", lambda *a: [])
    monkeypatch.setattr(adapter, "in_scope_target_count", lambda *a: 3)
    monkeypatch.setattr(findings, "summaries", lambda *a, **kw: {"total": 0})
    monkeypatch.setattr(findings, "thin_critical_high", lambda *a, **k: [])
    monkeypatch.setattr(findings, "root_severity_counts", lambda *a, **k: {})
    monkeypatch.delenv("CYBER_AGENT_DAST_FINDING_FLOOR_REQUIRED", raising=False)
    project = SimpleNamespace(id="p1")
    def propose(gaps=0):
        # Risk-coverage gaps only name the outcome; they never block it.
        monkeypatch.setattr(risk_coverage, "counts", lambda *a: {"gaps": gaps})
        return adapter.DastBinding(None).validate_completion(
            "conn", project, SimpleNamespace(from_facts=["origin", "f001"], description="done"),
        )
    return propose


def test_saturated_project_without_any_finding_gets_the_explicit_outcome(converged):
    assert converged() == "converged_no_findings"


def test_converged_with_risk_coverage_gaps_is_not_zero_findings(converged):
    assert converged(gaps=2) == "completed_with_unverified_gaps"


@pytest.mark.parametrize("severity", ["critical", "high", "medium", "low", "info"])
def test_any_reported_finding_keeps_the_plain_converged_outcome(
    monkeypatch, converged, severity
):
    monkeypatch.setattr(findings, "root_severity_counts", lambda *a, **k: {severity: 1})
    assert converged() == "converged"


def test_zero_findings_over_an_empty_scope_is_not_a_clean_result(
    monkeypatch, converged
):
    monkeypatch.setattr(adapter, "in_scope_target_count", lambda *a: 0)
    with pytest.raises(repo.SolvingConflict, match="at least one in-scope target"):
        converged()


def test_zero_findings_still_need_saturation(monkeypatch, converged):
    monkeypatch.setattr(adapter, "saturation_gaps", lambda *a: ["2 Step(s) still open"])
    with pytest.raises(repo.SolvingConflict, match="not yet saturated"):
        converged(gaps=1)


def test_floor_mode_still_rejects_zero_findings(monkeypatch, converged):
    monkeypatch.setenv("CYBER_AGENT_DAST_FINDING_FLOOR_REQUIRED", "true")
    with pytest.raises(repo.SolvingConflict, match="completion floor not met"):
        converged()


@pytest.fixture
def conn():
    engine = create_engine("sqlite://")
    metadata = MetaData()
    for source in (
        t.investigation_intents, t.investigation_assets, t.investigation_project_assets,
        t.investigation_facts, t.investigation_fact_assets, t.investigation_asset_observations,
        t.investigation_fact_observations, t.investigation_goals,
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
    with engine.begin() as connection:
        yield connection


def asset(conn, asset_id, *, kind="endpoint", role="discovered", scope="in_scope"):
    conn.execute(
        insert(t.investigation_assets).values(
            id=asset_id, namespace="ns", realm_id="r", kind=kind,
            identity_json="{}", label=asset_id, created_at=NOW,
        )
    )
    conn.execute(
        insert(t.investigation_project_assets).values(
            project_id="p1", asset_id=asset_id, role=role, scope_status=scope,
            first_seen_at=NOW, last_seen_at=NOW,
        )
    )


def test_in_scope_target_count_matches_the_coverage_denominator(conn):
    asset(conn, "ep", kind="endpoint")
    asset(conn, "origin", kind="web_origin")
    asset(conn, "dns", kind="domain")  # recon kinds stay outside the denominator
    asset(conn, "imported", role="imported")
    asset(conn, "outside", scope="out_of_scope")
    assert adapter.in_scope_target_count(conn, "p1") == 2
    assert adapter.in_scope_target_count(conn, "other") == 0


def test_completion_outcome_is_recorded_on_the_completion_intent(conn):
    conn.execute(
        insert(t.investigation_intents).values(
            id="i-done", project_id="p1", goal_id="g001", created_at=NOW,
            execution_json={"checkpoint": "kept"},
        )
    )
    repo.record_completion_outcome(conn, "p1", "i-done", "converged_no_findings")
    stored = conn.execute(
        select(t.investigation_intents.c.execution_json).where(
            t.investigation_intents.c.id == "i-done"
        )
    ).scalar_one()
    assert stored == {
        "checkpoint": "kept",
        "completion": {"outcome": "converged_no_findings"},
    }
