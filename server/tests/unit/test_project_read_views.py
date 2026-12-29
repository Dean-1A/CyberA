"""Project lists and task statistics remain global, read-only projections."""

from contextlib import contextmanager
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    event,
    insert,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes.projects import router
from cyber_agent.core.projects.models import ProjectNotFound
from cyber_agent.core.projects.repository import get_project
from cyber_agent.persistence.tables import projects


@pytest.fixture
def store():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    metadata = MetaData()
    columns = []
    for column in projects.c:
        kind = Integer() if column.name == "pk_id" else column.type.as_generic()
        if hasattr(kind, "collation"):
            kind.collation = None
        columns.append(
            Column(column.name, kind, primary_key=column.primary_key, nullable=True)
        )
    Table("projects", metadata, *columns)
    Table("security_findings", metadata, Column("project_id", String(128)))
    metadata.create_all(engine)

    @contextmanager
    def connection():
        with engine.connect() as conn:
            conn.info["cyber_agent_namespace"] = "local"
            yield conn

    database = SimpleNamespace(connection=connection, snapshot=connection, namespace="local")
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[services] = lambda: SimpleNamespace(database=database)
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(engine=engine, database=database, client=client)
    finally:
        engine.dispose()


# Rows of another (e.g. retired) scenario share the projects table.
OTHER = "other"


def add(store, number, title, status, *, owner="local", kind="dast", day=0):
    identity = "proj_" + f"{number:032x}"
    created_at = datetime(2026, 1, 1) + timedelta(days=day)
    with store.engine.begin() as conn:
        conn.execute(
            insert(projects).values(
                id=identity,
                namespace=owner,
                project_type=kind,
                title=title,
                status=status,
                execution_seconds=0,
                created_at=created_at,
                updated_at=created_at,
            )
        )
    return identity


def test_global_page_marks_foreign_owners_without_expanding_execution_scope(store):
    own = add(store, 1, "own", "active")
    foreign = add(store, 2, "foreign", "completed", owner="remote")
    response = store.client.get("/api/projects?limit=1&offset=1")
    assert response.status_code == 200
    assert response.headers["X-Total-Count"] == "2"
    assert [
        (row["id"], row["namespace"], row["read_only"]) for row in response.json()
    ] == [
        (foreign, "remote", True),
    ]
    with store.database.connection() as conn:
        assert get_project(conn, own).id == own
        with pytest.raises(ProjectNotFound):
            get_project(conn, foreign)


def test_search_and_home_order_keep_newest_first_within_a_page(store):
    add(store, 1, "Task A", "failed", owner="remote")
    newest = add(store, 2, "Task A", "active", day=2)
    add(store, 3, "unrelated", "active", day=3)
    add(store, 4, "Task A", "active", kind=OTHER, day=4)
    response = store.client.get(
        "/api/projects?project_type=dast&q=tAsK&order=home&limit=1"
    )
    assert response.headers["X-Total-Count"] == "2"
    assert [row["id"] for row in response.json()] == [newest]
    older = store.client.get(
        "/api/projects?project_type=dast&q=task&order=home&limit=1&offset=1"
    ).json()
    assert len(older) == 1


def test_cross_type_and_foreign_siblings_are_independent(store):
    add(store, 1, "same", "failed", kind=OTHER)
    add(store, 2, "same", "active", day=1)
    add(store, 3, "same", "failed", owner="remote", day=1)
    rows = store.client.get("/api/projects?project_type=dast").json()
    assert len(rows) == 2


def test_summary_counts_every_project_and_keeps_scenarios_apart(store):
    for number, status in enumerate(
        ("failed", "paused", "active", "completed", "failed"), 1
    ):
        add(
            store,
            number,
            "A",
            status,
            day=number,
            owner="local" if number % 2 else "remote",
        )
    add(store, 6, "B", "active", day=1)
    add(store, 7, "B", "failed", day=2, owner="remote")
    add(store, 8, "C", "failed")
    for number, status in enumerate(
        ("active", "verifying", "initializing", "paused", "failed", "completed"), 9
    ):
        add(store, number, str(number), status, kind=OTHER, owner="remote")
    # Same-titled projects are separate projects: no per-title deduplication.
    assert store.client.get("/api/projects/summary").json() == {
        "scenarios": {
            "dast": {
                "total": 8,
                "completed": 1,
                "active": 2,
                "waiting": 0,
                "failed": 4,
                "timed_out": 0,
                "paused": 1,
            },
            OTHER: {
                "total": 6,
                "completed": 1,
                "active": 3,
                "waiting": 0,
                "failed": 1,
                "timed_out": 0,
                "paused": 1,
            },
        }
    }


def test_empty_read_views_issue_only_selects(store):
    statements = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(store.engine, "before_cursor_execute", record)
    try:
        response = store.client.get("/api/projects")
        assert response.json() == [] and response.headers["X-Total-Count"] == "0"
        assert store.client.get("/api/projects/summary").json() == {"scenarios": {}}
    finally:
        event.remove(store.engine, "before_cursor_execute", record)
    assert statements and all(
        sql.lstrip().upper().startswith("SELECT") for sql in statements
    )


def test_waiting_is_counted_separately_and_ranked_before_paused(store):
    add(store, 1, "old failure", "failed")
    waiting = add(store, 2, "queued", "waiting", kind="dast")
    active = add(store, 3, "running", "active", kind="dast")
    add(store, 4, "paused", "paused", kind="dast")
    rows = store.client.get("/api/projects?project_type=dast&order=home").json()
    assert [row["id"] for row in rows[:2]] == [active, waiting]
    stats = store.client.get("/api/projects/summary").json()["scenarios"]["dast"]
    assert stats["active"] == 1 and stats["waiting"] == 1


def test_home_order_keeps_failures_together_ahead_of_timeouts(store):
    old_failure = add(store, 1, "old failure", "failed", kind="dast")
    timeout = add(store, 2, "exhausted", "timed_out", kind="dast", day=1)
    new_failure = add(store, 3, "new failure", "failed", kind="dast", day=2)
    done = add(store, 4, "done", "completed", kind="dast", day=3)
    rows = store.client.get("/api/projects?project_type=dast&order=home").json()
    assert [row["id"] for row in rows] == [new_failure, old_failure, timeout, done]


def test_timeout_can_be_filtered_separately_from_failed(store):
    add(store, 1, "exhausted", "timed_out", kind="dast")
    add(store, 2, "fault", "failed", kind="dast")
    stats = store.client.get("/api/projects/summary").json()["scenarios"]["dast"]
    assert stats["timed_out"] == stats["failed"] == 1
    page = store.client.get("/api/projects?project_type=dast&status=timed_out")
    assert [row["title"] for row in page.json()] == ["exhausted"]


def test_summary_counts_timeouts_of_every_scenario(store):
    add(store, 1, "long audit", "timed_out", kind=OTHER)
    add(store, 2, "slow scan", "timed_out", kind="dast")
    add(store, 3, "retried scan", "timed_out", kind="dast")
    add(store, 4, "retried scan", "active", kind="dast", day=1)
    response = store.client.get("/api/projects/summary")
    assert response.status_code == 200
    scenarios = response.json()["scenarios"]
    assert scenarios[OTHER]["timed_out"] == 1
    assert scenarios["dast"]["timed_out"] == 2
    assert scenarios["dast"]["active"] == 1
