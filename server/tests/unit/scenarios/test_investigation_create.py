"""A new project enters the queue as WAITING yet still opens its first Goal."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, select
from sqlalchemy.pool import StaticPool

from cyber_agent.core.projects.models import Project, ProjectStatus, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from tests.unit.scenarios.test_dast_ledger import MIRRORED

PROJECT = "proj_" + "c" * 32


@pytest.fixture
def store():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    metadata = MetaData()
    for source in MIRRORED:
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            default = column.server_default.arg if column.server_default is not None else None
            columns.append(Column(column.name, kind, primary_key=column.primary_key, nullable=True,
                                  server_default=default))
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def waiting(store):
    now = datetime.now(UTC)
    project = Project(
        id=PROJECT, project_type=ProjectType.DAST, title="queued", status=ProjectStatus.WAITING,
        created_at=now, updated_at=now, queued_at=now,
    )
    with store.begin() as conn:
        conn.execute(insert(t.projects).values(
            id=PROJECT, namespace="default", project_type="dast", title="queued",
            status="waiting", execution_seconds=0, created_at=now, updated_at=now, queued_at=now,
        ))
    return project


def test_creating_a_waiting_project_opens_its_first_goal(store, waiting):
    with store.begin() as conn:
        repo.create_project(conn, waiting, {
            "origin": "authorized target", "goal": "map the attack surface",
            "hints": [{"content": "start at the login page", "creator": "user"}],
        })
        goal = conn.execute(select(t.investigation_goals).where(
            t.investigation_goals.c.project_id == PROJECT)).mappings().one()
        state = conn.execute(select(t.investigation_projects).where(
            t.investigation_projects.c.project_id == PROJECT)).mappings().one()
    assert goal["description"] == "map the attack surface" and goal["status"] == "active"
    assert state["active_goal_id"] == goal["id"] and state["phase"] == "solving"


def test_users_still_cannot_add_a_goal_while_queued(store, waiting):
    with store.begin() as conn:
        repo.create_project(conn, waiting, {"origin": "authorized target", "goal": "first"})
        with pytest.raises(repo.SolvingConflict, match="only an active or paused Project"):
            repo.create_goal(conn, PROJECT, "second", [])
