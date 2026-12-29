"""Resource reclassification mutates only a settled Step, not a frozen Run."""

from types import SimpleNamespace

import pytest
from dispatcher_contracts import ExecutionPolicy
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, select

from cyber_agent.persistence import tables
from cyber_agent.scenarios.investigation import budgeting
from cyber_agent.scenarios.investigation import repository as repo


@pytest.fixture
def checkpoint(monkeypatch):
    source = tables.investigation_intents
    metadata = MetaData()
    columns = []
    for column in source.c:
        kind = Integer() if column.name == "pk_id" else column.type.as_generic()
        if hasattr(kind, "collation"):
            kind.collation = None
        columns.append(Column(column.name, kind, primary_key=column.primary_key, nullable=True))
    Table(source.name, metadata, *columns)
    engine = create_engine("sqlite://")
    metadata.create_all(engine)
    monkeypatch.setattr(repo, "scope", lambda *a, **kw: (None, {
        "active_goal_id": "g1",
    }))
    previous = SimpleNamespace(
        run_id="r1", work_ref="i1", status="succeeded", task_kind="execute",
        context={"goal_id": "g1", "browser_release_pending": False},
        spec=SimpleNamespace(execution=ExecutionPolicy(browser_access="none")),
    )
    monkeypatch.setattr(budgeting, "get_run", lambda *a: previous)
    monkeypatch.setattr(budgeting, "list_runs", lambda *a: [previous])
    try:
        with engine.begin() as conn:
            conn.execute(insert(source).values(
                id="i1", project_id="p1", goal_id="g1", requires_browser=False,
                execution_json={
                    "awaiting_replan": True, "segment": 0, "outcome": "needs_browser",
                    "last_execution_run_id": "r1",
                },
            ))
            yield conn, previous
    finally:
        engine.dispose()


def read_step(conn):
    return conn.execute(select(tables.investigation_intents)).mappings().one()


def test_checkpoint_requires_explicit_decide_grant(checkpoint):
    conn, previous = checkpoint
    with pytest.raises(repo.SolvingConflict, match="explicitly grant"):
        budgeting.resume(conn, "p1", ["i1"], "continue")
    assert read_step(conn)["requires_browser"] is False
    budgeting.resume(conn, "p1", ["i1"], "browser is necessary", requires_browser=True)
    row = read_step(conn)
    assert row["requires_browser"] is True
    assert row["execution_json"]["segment"] == 1
    assert row["execution_json"]["resume_from"] == "r1"
    assert row["execution_json"]["awaiting_replan"] is False
    assert previous.spec.execution.browser_access == "none"


def test_reclassification_waits_for_runtime_release(checkpoint):
    conn, previous = checkpoint
    previous.spec.execution = ExecutionPolicy(browser_access="project")
    previous.context["browser_release_pending"] = True
    with pytest.raises(repo.SolvingConflict, match="browser release"):
        budgeting.resume(conn, "p1", ["i1"], "retry", requires_browser=True)
    assert read_step(conn)["requires_browser"] is False


@pytest.mark.parametrize("changes", [
    {"claimed_run_id": "still-running"},
    {"execution_json": {"awaiting_replan": False}},
])
def test_running_or_uncheckpointed_steps_cannot_change_permissions(checkpoint, changes):
    from sqlalchemy import update

    conn, _ = checkpoint
    conn.execute(update(tables.investigation_intents).values(**changes))
    with pytest.raises(repo.SolvingConflict, match="awaiting replanning"):
        budgeting.resume(conn, "p1", ["i1"], "retry", requires_browser=True)
    assert read_step(conn)["requires_browser"] is False


def test_resume_of_an_unusable_session_starts_fresh(checkpoint):
    conn, _ = checkpoint
    source = tables.investigation_intents
    from sqlalchemy import update

    conn.execute(update(source).where(source.c.id == "i1").values(execution_json={
        "awaiting_replan": True, "segment": 0, "outcome": "model_unavailable",
        "last_execution_run_id": "r1", "session_unusable": True,
    }))
    budgeting.resume(conn, "p1", ["i1"], "rewrite the task")
    execution = read_step(conn)["execution_json"]
    assert execution["segment"] == 1
    # The rejected history is not replayed; the flag does not outlive the resume.
    assert execution["resume_from"] is None
    assert execution["session_unusable"] is False


def test_handback_retires_the_session_only_for_execute_runs(monkeypatch):
    calls = []
    monkeypatch.setattr(budgeting, "checkpoint", lambda *a, **kw: calls.append(("checkpoint", kw)))
    monkeypatch.setattr(budgeting, "set_execution", lambda conn, pid, ref, **kw: calls.append(("set", kw)))
    monkeypatch.setattr(budgeting.repo, "defer_reason", lambda *a: None)
    monkeypatch.setattr(budgeting, "load_settings", lambda conn: SimpleNamespace(
        agent_runtime=SimpleNamespace(min_reason_interval_seconds=0)))
    conn = SimpleNamespace(execute=lambda statement: None)
    run = SimpleNamespace(
        run_id="r1", work_ref="i1", task_kind="execute", context={},
    )
    budgeting.abandon_settlement(
        conn, "p1", run, "note", outcome="model_unavailable", session_unusable=True,
    )
    assert calls == [
        ("checkpoint", {"outcome": "model_unavailable"}),
        ("set", {"session_unusable": True}),
    ]
    calls.clear()
    budgeting.abandon_settlement(conn, "p1", run, "note")
    assert calls == [("checkpoint", {"outcome": "settlement_failed"})]
