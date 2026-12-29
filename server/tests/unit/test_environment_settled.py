"""Runs that can never get an environment stop polling and cleanup retries."""

from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, select

from cyber_agent.core.runs import repository
from cyber_agent.core.runs.coordinator import RunCoordinator, environment_unsettled
from cyber_agent.persistence.tables import project_runs

NOW = datetime(2026, 11, 5, tzinfo=UTC)


def remote(status="cancelled", age=timedelta(hours=7), attempts=()):
    return SimpleNamespace(
        status=SimpleNamespace(value=status),
        attempts=[
            SimpleNamespace(status=SimpleNamespace(value=state), environment_id=env)
            for state, env in attempts
        ],
        finished_at=NOW - age,
        updated_at=NOW - age,
    )


@pytest.mark.parametrize(
    "run,settled",
    [
        (remote(), True),
        (remote("failed", attempts=[("expired", None), ("failed", None)]), True),
        (remote(age=timedelta(hours=1)), False),
        (remote(attempts=[("cancelled", "env_1")]), False),
        (remote(attempts=[("provisioning", None)]), False),
        (remote("running"), False),
    ],
)
def test_environment_settles_only_after_the_late_publish_window(
    monkeypatch, run, settled
):
    monkeypatch.setattr(repository, "utc_now", lambda: NOW)
    assert repository.environment_settled(run) is settled


def test_settled_run_never_contacts_dispatcher(monkeypatch):
    coordinator = RunCoordinator.__new__(RunCoordinator)
    coordinator.database = SimpleNamespace(connection=lambda: nullcontext(None))
    coordinator.client = Mock()
    coordinator.results = SimpleNamespace(run_kinds={})
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.get_run",
        lambda conn, run_id: SimpleNamespace(
            task_kind="execute", status="cancelled", context={"environment_settled": True}
        ),
    )
    coordinator.sync_run("settled-run", environment_action="destroy")
    assert coordinator.client.mock_calls == []


def generic(column):
    kind = Integer() if column.name == "pk_id" else column.type.as_generic()
    if hasattr(kind, "collation"):
        kind.collation = None
    return Column(column.name, kind, primary_key=column.primary_key)


def test_unsettled_filter_keeps_unmarked_runs():
    engine = create_engine("sqlite://")
    table = Table(
        project_runs.name,
        MetaData(),
        *[
            generic(c)
            for c in project_runs.c
            if c.name in {"pk_id", "run_id", "context_json"}
        ],
    )
    table.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            insert(table),
            [
                {"run_id": "plain", "context_json": {}},
                {"run_id": "open", "context_json": {"environment_settled": False}},
                {"run_id": "settled", "context_json": {"environment_settled": True}},
            ],
        )
        rows = conn.execute(
            select(project_runs.c.run_id).where(environment_unsettled())
        ).scalars()
        assert sorted(rows) == ["open", "plain"]
