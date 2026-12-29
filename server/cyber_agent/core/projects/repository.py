from __future__ import annotations

from sqlalchemy import delete, insert, select, update
from sqlalchemy.engine import Connection

from cyber_agent.core.projects.models import (
    RUNNING_PROJECT_STATUSES,
    Project,
    ProjectNotFound,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.persistence.database import row_model, utc_now
from cyber_agent.persistence.scope import namespace
from cyber_agent.persistence.tables import project_runs, projects


def get_project(conn: Connection, project_id: str, *, lock: bool = False) -> Project:
    query = select(projects).where(
        projects.c.namespace == namespace(conn), projects.c.id == project_id
    )
    if lock:
        query = query.with_for_update()
    row = conn.execute(query).mappings().one_or_none()
    if row is None:
        raise ProjectNotFound("project does not exist")
    return row_model(Project, row)


def list_projects(
    conn: Connection,
    *,
    project_type: ProjectType | None = None,
    statuses: tuple[ProjectStatus, ...] | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[Project]:
    if not 1 <= limit <= 1000 or offset < 0:
        raise ValueError("invalid project pagination")
    query = select(projects).where(projects.c.namespace == namespace(conn))
    if project_type is not None:
        query = query.where(projects.c.project_type == project_type.value)
    if statuses is not None:
        query = query.where(
            projects.c.status.in_([status.value for status in statuses])
        )
    query = (
        query.order_by(projects.c.created_at, projects.c.id).offset(offset).limit(limit)
    )
    return [row_model(Project, row) for row in conn.execute(query).mappings()]


def insert_project(conn: Connection, project: Project) -> None:
    """Caller creates the scene aggregate in the same transaction."""
    conn.execute(
        insert(projects).values(
            namespace=namespace(conn), **project.model_dump(exclude={"capabilities"})
        )
    )


def set_status(conn: Connection, project_id: str, status: ProjectStatus) -> Project:
    """Lifecycle callers hold the Project lock and enforce scenario transitions."""
    project = get_project(conn, project_id, lock=True)
    now = utc_now()
    values = {"status": status.value, "updated_at": now}
    was_running = project.status in RUNNING_PROJECT_STATUSES
    will_run = status in RUNNING_PROJECT_STATUSES
    if was_running and not will_run:
        values.update(
            execution_seconds=int(project.elapsed_execution_seconds(now)),
            started_at=None,
        )
    elif will_run and not was_running:
        values["started_at"] = now
    if status is ProjectStatus.WAITING and project.status is not status:
        values["queued_at"] = now
    conn.execute(
        update(projects)
        .where(projects.c.id == project_id)
        .values(**values)
    )
    return get_project(conn, project_id)


def enqueue(conn: Connection, project_id: str) -> Project:
    """Put a project in line for admission; the one entry to the waiting queue.

    Admission later moves it to its scenario's ``admission_status``.
    """
    return set_status(conn, project_id, ProjectStatus.WAITING)


def set_title(conn: Connection, project_id: str, title: str) -> Project:
    project = get_project(conn, project_id, lock=True)
    validated = Project.model_validate(
        {
            **project.model_dump(exclude={"capabilities"}),
            "title": title,
            "updated_at": utc_now(),
        }
    )
    conn.execute(
        update(projects)
        .where(projects.c.id == project_id)
        .values(title=validated.title, updated_at=validated.updated_at)
    )
    return validated


def delete_project(conn: Connection, scenario, project: Project):
    """Delete the project's business rows, Runs and the project row; returns the
    scenario's post-commit cleanup callable, if any."""
    after_delete = scenario.delete_project(conn, project)
    conn.execute(delete(project_runs).where(project_runs.c.project_id == project.id))
    conn.execute(delete(projects).where(projects.c.id == project.id))
    return after_delete
