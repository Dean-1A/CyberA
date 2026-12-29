"""Risk-class coverage: records what risk class was examined on a surface,
negatives included, without a completion gate."""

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
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import traffic
from cyber_agent.scenarios.investigation.assets import coverage, risk_coverage, service
from cyber_agent.security.data_envelope import DataEnvelope

PROJECT = SimpleNamespace(
    id="p1", project_type="dast", require_capability=lambda name: None
)
RUN = SimpleNamespace(run_id="run-1", work_ref="i001")


@pytest.fixture
def store(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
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
    counter = iter(f"o{n:03d}" for n in range(1, 50))
    monkeypatch.setattr(service, "new_id", lambda *a: next(counter))
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(
                project_id="p1", phase="solving", active_goal_id="g001", asset_revision=0
            )
        )
        for asset_id in ("a1", "a2"):
            conn.execute(
                insert(t.investigation_assets).values(
                    id=asset_id, namespace="ns", realm_id="r", kind="endpoint",
                    identity_json="{}", label=f"GET /{asset_id}",
                    created_at=datetime(2026, 1, 1),
                )
            )
            conn.execute(
                insert(t.investigation_project_assets).values(
                    project_id="p1", asset_id=asset_id, scope_status="in_scope",
                    role="observed", first_seen_at=datetime(2026, 1, 1),
                    last_seen_at=datetime(2026, 1, 1),
                )
            )
        conn.execute(insert(t.investigation_facts).values(
            project_id="p1", id="f001", claim="c", evidence="e", created_at=datetime(2026, 1, 1),
        ))
        conn.execute(insert(t.investigation_facts).values(
            project_id="other", id="f002", claim="c", evidence="e", created_at=datetime(2026, 1, 1),
        ))
        yield SimpleNamespace(conn=conn)
    engine.dispose()


def rows(conn):
    return conn.execute(select(t.investigation_asset_observations)).mappings().all()


def test_record_with_evidence_has_no_gap(store):
    out = service.record_risk_coverage(store.conn, PROJECT, RUN, 1, {"entries": [
        {"asset_id": "a1", "risk_area": "access_control",
         "outcome": "no_issue_found", "evidence": "f12"},
    ]})
    assert out["risk_coverage"][0]["observation_id"] == "o001"
    assert "gap" not in out["risk_coverage"][0]
    row = rows(store.conn)[0]
    assert row["attributes_json"]["source_kind"] == "agent_dimension_outcome"
    assert row["attributes_json"]["risk_area"] == "access_control"


def test_negative_without_evidence_is_recorded_as_gap(store):
    out = service.record_risk_coverage(store.conn, PROJECT, RUN, 1, {"entries": [
        {"asset_id": "a1", "risk_area": "ssrf", "outcome": "no_issue_found"},
        {"asset_id": "a2", "risk_area": "xss", "outcome": "ruled_out"},
    ]})
    gaps = {e["asset_id"]: e.get("gap") for e in out["risk_coverage"]}
    assert gaps == {"a1": "no_evidence", "a2": "no_reason"}
    # Advisory: the rows are still written despite the gap.
    assert len(rows(store.conn)) == 2


def test_rows_are_kept_out_of_probe_evidence(store):
    service.record_risk_coverage(store.conn, PROJECT, RUN, 1, {"entries": [
        {"asset_id": "a1", "risk_area": "xss", "outcome": "no_issue_found",
         "evidence": "f1"},
    ]})
    probes = store.conn.execute(
        select(coverage.OBS.c.id).where(coverage.run_probe(coverage.OBS))
    ).all()
    assert probes == []


def test_asset_outside_project_is_rejected(store):
    with pytest.raises(repo.SolvingConflict, match="applies to assets of this project"):
        service.record_risk_coverage(store.conn, PROJECT, RUN, 1, {"entries": [
            {"asset_id": "ghost", "risk_area": "csrf", "outcome": "reported"},
        ]})


def test_duplicate_pair_in_batch_is_rejected(store):
    with pytest.raises(Exception, match="unique"):
        service.record_risk_coverage(store.conn, PROJECT, RUN, 1, {"entries": [
            {"asset_id": "a1", "risk_area": "xss", "outcome": "no_issue_found"},
            {"asset_id": "a1", "risk_area": "xss", "outcome": "ruled_out"},
        ]})


def record(conn, *entries):
    return service.record_risk_coverage(conn, PROJECT, RUN, 1, {"entries": list(entries)})


def test_injection_is_a_risk_area(store):
    out = record(store.conn, {"asset_id": "a1", "risk_area": "injection",
                              "outcome": "no_issue_found", "evidence": "f001 SQLi 对照"})
    assert "gap" not in out["risk_coverage"][0]
    assert risk_coverage.current(store.conn, "p1")[0]["risk_area"] == "injection"


def test_gap_is_stored_and_counted(store):
    record(store.conn,
           {"asset_id": "a1", "risk_area": "ssrf", "outcome": "no_issue_found"},
           {"asset_id": "a2", "risk_area": "xss", "outcome": "needs_followup"})
    attrs = {row["asset_id"]: row["attributes_json"] for row in rows(store.conn)}
    assert attrs["a1"]["gap"] == "no_evidence" and "gap" not in attrs["a2"]
    counts = risk_coverage.counts(store.conn, "p1")
    assert counts["gaps"] == 2 and counts["entries"] == 2 and counts["assets"] == 2
    assert counts["by_area"] == {"ssrf": {"no_issue_found": 1}, "xss": {"needs_followup": 1}}


def test_newest_entry_per_pair_is_current(store):
    record(store.conn, {"asset_id": "a1", "risk_area": "ssrf", "outcome": "no_issue_found"})
    record(store.conn, {"asset_id": "a1", "risk_area": "ssrf", "outcome": "reported",
                        "evidence": "f001"})
    [entry] = risk_coverage.current(store.conn, "p1")
    assert entry["outcome"] == "reported" and entry["gap"] is None
    assert risk_coverage.counts(store.conn, "p1")["gaps"] == 0


@pytest.mark.parametrize("evidence", ["f002", "f999", "o_" + "a" * 32, "12-deadbeef"])
def test_unknown_evidence_id_rejects_the_batch(store, monkeypatch, evidence):
    monkeypatch.setattr(traffic, "known_ids", lambda project_id, ids: set())
    with pytest.raises(repo.SolvingConflict, match="not found in this project"):
        record(store.conn,
               {"asset_id": "a2", "risk_area": "xss", "outcome": "ruled_out", "reason": "r"},
               {"asset_id": "a1", "risk_area": "xss", "outcome": "no_issue_found",
                "evidence": f"对照见 {evidence}"})
    assert rows(store.conn) == []


def test_existing_evidence_ids_are_accepted(store, monkeypatch):
    monkeypatch.setattr(traffic, "known_ids", lambda project_id, ids: set(ids))
    record(store.conn, {"asset_id": "a1", "risk_area": "xss", "outcome": "no_issue_found",
                        "evidence": "f12 free text"})
    observation = rows(store.conn)[0]["id"]
    out = record(store.conn, {"asset_id": "a1", "risk_area": "ssrf", "outcome": "no_issue_found",
                              "evidence": f"f001 {observation} 12-deadbeef"})
    assert "gap" not in out["risk_coverage"][0]


def test_report_section_counts_gaps_and_completeness(store):
    record(store.conn,
           {"asset_id": "a1", "risk_area": "injection", "outcome": "no_issue_found"},
           {"asset_id": "a2", "risk_area": "injection", "outcome": "reported", "evidence": "f001"},
           {"asset_id": "a2", "risk_area": "ssrf", "outcome": "needs_followup"})
    entries = risk_coverage.current(store.conn, "p1")
    complete = risk_coverage.report_section(entries, "complete")
    assert complete.startswith("### 风险覆盖与缺口\n完整度：完整（目标自然达成）")
    assert "未检查或有缺口不等于没有风险" in complete
    assert "- injection：reported 1、no_issue_found 1" in complete
    assert "缺口 2 项" in complete
    assert "UNTRUSTED_DATA" not in complete  # Stored text: no per-prompt fence.
    assert "- a1 · injection · no_issue_found：no_evidence" in complete
    for kind, label in (("manual", "人工结项"), ("timeout", "执行时间耗尽")):
        assert f"完整度：不完整（{label}）" in risk_coverage.report_section(entries, kind)


def test_report_caps_listed_gaps(store, monkeypatch):
    monkeypatch.setattr(risk_coverage, "REPORT_GAPS", 1)
    record(store.conn,
           {"asset_id": "a1", "risk_area": "xss", "outcome": "needs_followup"},
           {"asset_id": "a2", "risk_area": "xss", "outcome": "needs_followup"})
    text = risk_coverage.report_section(risk_coverage.current(store.conn, "p1"), "complete")
    assert "另有 1 项缺口" in text and "a2 · xss" not in text


def test_decide_summary_is_compact_and_empty_without_records(store):
    assert risk_coverage.decide_summary(store.conn, "p1") == ""
    areas = ("xss", "ssrf", "injection", "access_control", "authn", "csrf", "info_disclosure")
    record(store.conn,
           *({"asset_id": a, "risk_area": area, "outcome": "needs_followup"}
             for a in ("a1", "a2") for area in areas))
    text = risk_coverage.decide_summary(store.conn, "p1", DataEnvelope(nonce="n"))
    assert text.startswith("风险覆盖：14 项（needs_followup 14）；缺口 14 项")
    assert text.count("\n- a") == 12 and "另有 2 项" in text
    assert "[[UNTRUSTED_DATA nonce=n field=risk_coverage_gaps]]" in text


def test_completion_writes_the_section_and_is_never_gated(store, monkeypatch):
    from cyber_agent.scenarios.investigation.dast import adapter

    record(store.conn, {"asset_id": "a1", "risk_area": "injection", "outcome": "needs_followup"})
    binding = adapter.DastBinding(None)
    monkeypatch.setattr(binding, "validate_completion", lambda *a: "converged")
    saved = {}
    monkeypatch.setattr(adapter.repo, "achieve_goal",
                        lambda conn, pid, facts, text, worker, run_id=None:
                        saved.update(text=text) or {"id": "i009"})
    monkeypatch.setattr(adapter.repo, "record_completion_outcome",
                        lambda conn, pid, cid, outcome, **details: saved.update(details))
    parsed = SimpleNamespace(from_facts=["f001"], description="done", worker="alice")
    binding.accept_manual_completion(store.conn, PROJECT, parsed)
    assert saved["text"].startswith("done\n\n### 风险覆盖与缺口\n完整度：不完整（人工结项）")
    assert saved["risk_coverage"]["gaps"] == 1
    assert saved["risk_coverage"]["completeness"] == {
        "complete": False, "state": "manual", "label": "人工结项",
    }
    from cyber_agent.scenarios.investigation import binding as binding_module

    monkeypatch.setattr(binding_module, "set_status", lambda *a: None)
    binding.complete_goal(store.conn, PROJECT, SimpleNamespace(worker_profile="w", run_id="r"), parsed)
    assert "完整度：完整（目标自然达成）" in saved["text"]
    assert saved["risk_coverage"]["completeness"]["complete"] is True


def test_decide_prompt_context_carries_the_summary_only_with_records(store):
    from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
    from cyber_agent.scenarios.investigation.scenario_prompts import PromptAssembly

    summary = PromptAssembly._risk_coverage_context
    dast = SimpleNamespace(id=PROJECT.id, capabilities=CAPABILITIES[ProjectType.DAST])
    assert summary(store.conn, dast) == ""
    record(store.conn, {"asset_id": "a1", "risk_area": "xss", "outcome": "reported",
                        "evidence": "f001"})
    assert summary(store.conn, dast) == (
        "<risk_coverage>\n风险覆盖：1 项（reported 1）；缺口 0 项\n</risk_coverage>"
    )
    # Scenes without asset_intel never read the ledger.
    other = SimpleNamespace(id=PROJECT.id, capabilities=tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c != "asset_intel"))
    assert summary(store.conn, other) == ""
    assert summary(None, dast) == ""
