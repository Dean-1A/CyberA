"""Finish citations stay within the current task's saved facts."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import ResultSubmission, canonical_sha256
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, update

from cyber_agent.core.projects.models import ProjectStatus, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.results import RESULT_MODELS
from cyber_agent.scenarios.investigation.scenario import (
    RESULT_COMMITTING_GRACE_SECONDS,
    InvestigationScenario,
    settle_finish_fact_ids,
)
from tests.binding_support import binding_stub, project_stub


def _sqlite_conn(monkeypatch, *sources):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in sources:
        cols = []
        for col in source.c:
            kind = Integer() if col.name == "pk_id" else col.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            cols.append(Column(col.name, kind, primary_key=col.primary_key, nullable=True))
        Table(source.name, metadata, *cols)
    metadata.create_all(engine)
    conn = engine.connect()
    monkeypatch.setattr("cyber_agent.persistence.scope.namespace", lambda _conn: "default")
    return conn, engine


def test_valid_subset_keeps_citation_order():
    assert settle_finish_fact_ids(
        ["f001", "f099", "f003", "f001"], {"f001", "f002", "f003"}
    ) == ["f001", "f003"]


def test_invalid_citations_fall_back_to_saved_products():
    assert settle_finish_fact_ids(["f099"], {"f002", "f001"}) == ["f001", "f002"]


def test_missing_saved_products_still_rejects():
    assert settle_finish_fact_ids(["f001"], set()) is None


def test_finish_intent_prefers_active_products_and_concludes_with_withdrawn(monkeypatch):
    conn, engine = _sqlite_conn(
        monkeypatch,
        t.investigation_projects,
        t.investigation_facts,
        t.investigation_intents,
        t.investigation_intent_edges,
        t.investigation_fact_assets,
        t.investigation_fact_observations,
        t.investigation_intent_assets,
    )
    try:
        now = datetime(2026, 11, 26, 20, 30, tzinfo=UTC)
        conn.execute(
            insert(t.investigation_projects).values(
                project_id="p1", phase="solving", origin_description="origin"
            )
        )
        conn.execute(
            insert(t.investigation_intents).values(
                project_id="p1", id="i096", description="probe", worker="pi", created_at=now
            )
        )
        for fid, withdrawn in (("f343", now), ("f336", None)):
            conn.execute(
                insert(t.investigation_facts).values(
                    project_id="p1",
                    id=fid,
                    claim=fid,
                    evidence="ev",
                    created_at=now,
                    withdrawn_at=withdrawn,
                )
            )
            conn.execute(
                insert(t.investigation_intent_edges).values(
                    project_id="p1", intent_id="i096", fact_id=fid, edge_role="product"
                )
            )
        monkeypatch.setattr(repo, "require_solving", lambda *args: (SimpleNamespace(id="p1"), {}))
        monkeypatch.setattr(repo, "advance_frontier", lambda *args, **kw: None)
        scenario = object.__new__(InvestigationScenario)
        project = SimpleNamespace(id="p1", project_type=ProjectType.DAST)
        run = SimpleNamespace(run_id="r1", work_ref="i096")

        # Partial withdrawal: drops withdrawn f343 and settles on active f336.
        settled = scenario._finish_fact_ids(conn, project, run, ["f343", "f336"])
        assert settled == ["f336"]

        # All products withdrawn: still falls back and concludes without deadlocking.
        conn.execute(
            update(t.investigation_facts)
            .where(t.investigation_facts.c.id == "f336")
            .values(withdrawn_at=now)
        )
        settled_all = scenario._finish_fact_ids(conn, project, run, ["f343", "f336"])
        assert settled_all == ["f343", "f336"]
        concluded = repo.conclude(conn, "p1", "i096", "pi", None, fact_ids=settled_all)
        assert concluded["fact"]["id"] == "f343"
        assert concluded["intent"]["concluded_at"] is not None
    finally:
        conn.close()
        engine.dispose()


def test_expire_project_defers_only_fresh_result_committing(monkeypatch):
    conn, engine = _sqlite_conn(
        monkeypatch, t.projects, t.investigation_projects, t.project_runs
    )
    try:
        now = utc_now()
        project = project_stub(
            id="proj_" + "b" * 32,
            project_type=ProjectType.DAST,
            started_at=now - timedelta(seconds=60),
        )
        conn.execute(
            insert(t.projects).values(
                id=project.id,
                namespace="default",
                project_type="dast",
                title="t",
                status="active",
                created_at=now,
                updated_at=now,
                started_at=project.started_at,
                execution_seconds=0,
            )
        )
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=project.id, phase="solving", origin_description="origin"
            )
        )
        conn.execute(
            insert(t.project_runs).values(
                run_id=project.id + "/execute_conclude/i096",
                project_id=project.id,
                scenario="dast",
                task_kind="execute_conclude",
                worker_profile="pi",
                status="result_committing",
                spec_json={},
                spec_sha256="0" * 64,
                context_json={},
                created_at=now,
                updated_at=now,
            )
        )
        scenario = object.__new__(InvestigationScenario)
        scenario.project_type = ProjectType.DAST
        scenario.binding = SimpleNamespace(timed_out=lambda *_: True)
        scenario.configured_timeout = lambda _conn: 30
        scenario.execution_budget = lambda _conn: 30
        statuses = []
        monkeypatch.setattr(
            "cyber_agent.scenarios.investigation.scenario.set_status",
            lambda _conn, pid, status: statuses.append((pid, status)),
        )

        # Fresh result_committing wins over deadline.
        assert scenario.expire_project(conn, project)
        assert statuses == []

        # Stale result_committing past grace period does not keep project active forever.
        conn.execute(
            update(t.project_runs)
            .where(t.project_runs.c.project_id == project.id)
            .values(updated_at=now - timedelta(seconds=RESULT_COMMITTING_GRACE_SECONDS + 1))
        )
        assert scenario.expire_project(conn, project)
        assert statuses == [(project.id, ProjectStatus.TIMED_OUT)]
    finally:
        conn.close()
        engine.dispose()


@pytest.mark.parametrize("cited", [["f099"], ["f001", "f099"]])
def test_finish_validation_preserves_original_submission_and_hash(monkeypatch, cited):
    scenario = object.__new__(InvestigationScenario)
    scenario.binding = binding_stub(result_models=RESULT_MODELS)
    scenario.run_is_active = Mock(return_value=True)
    run = SimpleNamespace(run_id="run", work_ref="intent", task_kind="execute")
    monkeypatch.setattr(repo, "require_solving", Mock())
    monkeypatch.setattr(repo, "record", Mock(return_value={"claimed_run_id": "run"}))
    monkeypatch.setattr(
        repo,
        "rows",
        Mock(
            return_value=[
                {"intent_id": "intent", "edge_role": "product", "fact_id": "f001"}
            ]
        ),
    )
    result = ResultSubmission(
        tool_name="finish_intent", arguments={"fact_ids": cited, "summary": "done"}
    )
    original, digest = result.model_dump(mode="json"), canonical_sha256(result)
    scenario.validate_result(None, SimpleNamespace(id="project"), run, result)
    assert result.model_dump(mode="json") == original
    assert canonical_sha256(result) == digest
