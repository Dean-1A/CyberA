"""Convergence exit: a saturated project may conclude below the finding target."""

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import findings
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast import adapter

T0 = datetime(2026, 1, 1)


def at(minutes):
    return T0 + timedelta(minutes=minutes)


@pytest.fixture
def conn():
    engine = create_engine("sqlite://")
    metadata = MetaData()
    for source in (
        t.investigation_intents,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_fact_assets,
        t.security_findings,
        t.investigation_finding_context,
        t.investigation_finding_occurrences,
        t.investigation_finding_facts,
        t.investigation_facts,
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


def step(conn, intent_id, created, concluded, **extra):
    conn.execute(
        insert(t.investigation_intents).values(
            id=intent_id,
            project_id="p1",
            goal_id="g001",
            created_at=at(created),
            concluded_at=None if concluded is None else at(concluded),
            **extra,
        )
    )


def asset(conn, asset_id, seen, *, role="discovered", scope="in_scope"):
    conn.execute(
        insert(t.investigation_assets).values(
            id=asset_id,
            namespace="ns",
            realm_id="r",
            kind="endpoint",
            identity_json="{}",
            label=f"GET /{asset_id}",
            created_at=at(seen),
        )
    )
    conn.execute(
        insert(t.investigation_project_assets).values(
            project_id="p1",
            asset_id=asset_id,
            role=role,
            scope_status=scope,
            first_seen_at=at(seen),
            last_seen_at=at(seen),
        )
    )


def finding(conn, finding_id, created, *, severity="high", verification="not_assessed",
            details=None):
    conn.execute(
        insert(t.security_findings).values(
            id=finding_id,
            project_id="p1",
            title=finding_id,
            severity=severity,
            verification_status=verification,
            created_at=at(created),
        )
    )
    conn.execute(
        insert(t.investigation_finding_context).values(
            project_id="p1", finding_id=finding_id, details_json=details
        )
    )
    conn.execute(
        insert(t.investigation_finding_occurrences).values(
            project_id="p1", finding_id=finding_id, goal_id="g001", created_at=at(created)
        )
    )


def test_delivery_counts_only_verified_findings(conn):
    finding(conn, 1, 0, severity="critical", verification="verified")
    finding(conn, 2, 0, verification="verified")
    finding(conn, 3, 0, verification="unverified")  # not proven
    finding(conn, 5, 0, verification="verified")
    assert findings.root_severity_counts(conn, "p1", "g001", countable_only=True) == {"critical": 1, "high": 2}
    # Thin-evidence gating looks only at what would count.
    thin = findings.thin_critical_high(conn, "p1", "g001", countable_only=True)
    assert sorted(thin) == ["#1 1", "#2 2", "#5 5"]
    # Without countable_only, unverified ones are checked too.
    assert sorted(findings.thin_critical_high(conn, "p1", "g001")) == [
        "#1 1", "#2 2", "#3 3", "#5 5"
    ]


def test_high_finding_counts_only_active_local_fact_anchors(conn):
    finding(conn, 1, 0)
    facts = t.investigation_facts
    links = t.investigation_finding_facts
    thin = ["#1 1"]
    conn.execute(insert(facts).values(project_id="p1", id="f001", evidence="local baseline"))
    conn.execute(insert(links).values(project_id="p1", finding_id=1, fact_id="f001"))
    assert findings.thin_critical_high(conn, "p1", "g001") == thin

    conn.execute(insert(facts).values(project_id="p2", id="f001", evidence="peer evidence"))
    assert findings.thin_critical_high(conn, "p1", "g001") == thin

    conn.execute(insert(facts).values(project_id="p1", id="f002", evidence="local proof"))
    conn.execute(insert(links).values(project_id="p1", finding_id=1, fact_id="f002"))
    assert findings.thin_critical_high(conn, "p1", "g001") == []

    conn.execute(
        facts.update().where(facts.c.project_id == "p1", facts.c.id == "f002")
        .values(withdrawn_at=at(1))
    )
    assert findings.thin_critical_high(conn, "p1", "g001") == thin


def test_open_or_checkpointed_step_blocks_convergence(conn):
    step(conn, "i001", 0, 10)
    step(conn, "i002", 10, None)
    gaps = adapter.saturation_gaps(conn, "p1", "g001", 1)
    assert len(gaps) == 1 and "still open" in gaps[0] and "i002" in gaps[0]


def test_abandoned_and_other_goal_steps_are_ignored(conn):
    step(conn, "i001", 0, 10)
    step(conn, "i002", 10, None, execution_json={"abandoned": True})
    conn.execute(
        insert(t.investigation_intents).values(
            id="i003", project_id="p1", goal_id="g000", created_at=at(0)
        )
    )
    assert adapter.saturation_gaps(conn, "p1", "g001", 1) == []


def test_window_needs_enough_executed_steps(conn):
    step(conn, "i001", 0, 10)
    # Born concluded (goal completion / reopen feedback): did no exploration.
    step(conn, "i002", 20, 20, to_fact_id="goal")
    gaps = adapter.saturation_gaps(conn, "p1", "g001", 2)
    assert gaps == ["only 1 concluded Step(s), need at least 2"]


def test_new_asset_or_finding_inside_window_blocks_convergence(conn):
    step(conn, "i001", 0, 10)
    step(conn, "i002", 20, 30)
    step(conn, "i003", 40, 50)
    asset(conn, "old", 5)
    finding(conn, "f-old", 8)
    assert adapter.saturation_gaps(conn, "p1", "g001", 2) == []

    asset(conn, "imported", 45, role="imported")
    asset(conn, "outside", 45, scope="out_of_scope")
    assert adapter.saturation_gaps(conn, "p1", "g001", 2) == []

    asset(conn, "new", 25)
    finding(conn, "f-new", 45)
    gaps = adapter.saturation_gaps(conn, "p1", "g001", 2)
    assert len(gaps) == 2
    assert "1 in-scope target asset(s)" in gaps[0]
    assert "1 finding(s)" in gaps[1]
    # A wider window reaches back to the older asset and finding as well.
    assert "2 in-scope" in adapter.saturation_gaps(conn, "p1", "g001", 3)[0]


@pytest.fixture
def below_target(monkeypatch):
    """Every earlier gate passes; delivered findings sit below 1 critical + 3 high."""
    monkeypatch.setattr(adapter.repo, "validate_sources", lambda *a: [])
    monkeypatch.setattr(
        adapter.repo, "scope", lambda conn, pid: (None, {"active_goal_id": "g001"})
    )
    monkeypatch.setattr(adapter.repo, "rows", lambda *a: [])
    monkeypatch.setattr(adapter, "untested_target_assets", lambda *a: [])
    monkeypatch.setattr(findings, "summaries", lambda *a, **kw: {"total": 2})
    monkeypatch.setattr(findings, "thin_critical_high", lambda *a, **k: [])
    monkeypatch.setattr(findings, "root_severity_counts", lambda *a, **k: {"high": 2})
    monkeypatch.delenv("CYBER_AGENT_DAST_FINDING_FLOOR_REQUIRED", raising=False)
    monkeypatch.delenv("CYBER_AGENT_DAST_SATURATION_STEPS", raising=False)
    monkeypatch.setattr(adapter.risk_coverage, "counts", lambda *a: {"gaps": 0})
    project = SimpleNamespace(id="p1")
    proposal = SimpleNamespace(from_facts=["origin", "f001"], description="done")
    return lambda: adapter.DastBinding(None).validate_completion(
        "conn", project, proposal
    )


def test_saturated_project_concludes_below_target(monkeypatch, below_target):
    seen = []
    monkeypatch.setattr(
        adapter, "saturation_gaps", lambda conn, pid, goal, window: seen.append(window) or []
    )
    assert below_target() == "converged"
    assert seen == [5]
    monkeypatch.setenv("CYBER_AGENT_DAST_SATURATION_STEPS", "8")
    below_target()
    assert seen == [5, 8]


def test_unsaturated_project_is_told_what_is_missing(monkeypatch, below_target):
    monkeypatch.setattr(adapter, "saturation_gaps", lambda *a: ["2 Step(s) still open"])
    with pytest.raises(repo.SolvingConflict, match="not yet saturated: 2 Step"):
        below_target()


def test_finding_floor_can_stay_a_hard_gate(monkeypatch, below_target):
    monkeypatch.setattr(adapter, "saturation_gaps", lambda *a: [])
    monkeypatch.setenv("CYBER_AGENT_DAST_FINDING_FLOOR_REQUIRED", "true")
    with pytest.raises(repo.SolvingConflict, match="completion floor not met"):
        below_target()


def test_meeting_the_target_needs_no_saturation(monkeypatch, below_target):
    monkeypatch.setattr(
        findings, "root_severity_counts", lambda *a, **k: {"critical": 1, "high": 3}
    )
    monkeypatch.setattr(adapter, "saturation_gaps", lambda *a: ["never consulted"])
    assert below_target() == "goal_met"


def test_excluded_new_asset_does_not_block_saturation(conn):
    step(conn, "i001", 0, 10)
    asset(conn, "a_dead", seen=8)
    conn.execute(
        insert(t.investigation_asset_observations).values(
            id="obs_probe",
            project_id="p1",
            asset_id="a_dead",
            run_id="r1",
            attempt=1,
            intent_id="i001",
            source_kind="agent_reported",
            summary="502 Bad Gateway",
            attributes_json={"source_kind": "agent_reported"},
            created_at=at(8),
        )
    )
    conn.execute(
        insert(t.investigation_asset_observations).values(
            id="obs_excl",
            project_id="p1",
            asset_id="a_dead",
            run_id="r1",
            attempt=1,
            intent_id="i001",
            source_kind="agent_exclusion",
            summary="dead_upstream: 持续 502",
            attributes_json={
                "source_kind": "agent_exclusion",
                "probe_observation_id": "obs_probe",
                "reason_code": "dead_upstream",
                "rationale": "两次间隔复测仍 502",
                "retest_when": "上游恢复时",
            },
            created_at=at(9),
        )
    )
    assert adapter.saturation_gaps(conn, "p1", "g001", 1) == []
