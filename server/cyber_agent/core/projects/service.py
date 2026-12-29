from __future__ import annotations

from contextlib import contextmanager

from cyber_agent.core.projects.locks import ProjectLocks
from cyber_agent.core.projects.models import (
    Project,
    ProjectStatus,
    ProjectType,
    new_project_id,
)
from cyber_agent.core.projects.repository import (
    delete_project,
    enqueue,
    get_project,
    insert_project,
    list_projects,
    set_status,
)
from cyber_agent.core.runs.repository import RunConflict, list_runs
from cyber_agent.persistence.database import utc_now


class ProjectService:
    def __init__(self, database, scenarios, coordinator=None):
        self.database, self.scenarios, self.coordinator = (
            database,
            scenarios,
            coordinator,
        )
        self.locks = coordinator.locks if coordinator else ProjectLocks()

    @contextmanager
    def mutation(self, project_id, *, project_type=None, capability=None):
        with self.locks.for_project(project_id):
            with self.database.transaction() as conn:
                project = get_project(conn, project_id, lock=True)
                if capability is not None:
                    project.require_capability(capability)
                if project_type is not None:
                    project.require_type(project_type)
                if any(
                    run.status == "result_committing"
                    for run in list_runs(conn, project_id, pending_only=True)
                ):
                    raise RunConflict("Project has a result awaiting recovery")
                yield conn, project

    def create(self, request):
        kind = ProjectType(request["project_type"])
        scenario = self.scenarios.get(kind)
        now = utc_now()
        project = Project(
            id=new_project_id(),
            project_type=kind,
            title=request["title"],
            status=ProjectStatus.WAITING,
            preferred_worker=request.get("preferred_worker"),
            created_at=now,
            updated_at=now,
            queued_at=now,
        )
        with self.database.transaction() as conn:
            # Inserted as WAITING with queued_at: creation is the queue entry.
            insert_project(conn, project)
            scenario.create_project(conn, project, request)
        scenario.after_create(project, request)
        return self.detail(project.id)

    def detail(self, project_id):
        # The blackboard is assembled by several reads. A read-only snapshot makes
        # them agree without taking the writer's project lock or row lock.
        with self.database.snapshot() as conn:
            project = get_project(conn, project_id)
            return {
                "project": project,
                **self.scenarios.get(project.project_type).project_detail(
                    conn, project
                ),
            }

    def heat(self, project_id):
        """Derived FGS heat view, cached by the scenario on its source revisions."""
        with self.database.snapshot() as conn:
            project = get_project(conn, project_id)
            return self.scenarios.get(project.project_type).project_heat(conn, project)

    def list(self, **kwargs):
        with self.database.connection() as conn:
            return list_projects(conn, **kwargs)

    def status(self, project_id, status):
        if status is ProjectStatus.PAUSED and self.coordinator:
            self.coordinator.pause_project(project_id)
        else:
            with self.mutation(project_id) as (conn, project):
                if project.status not in {
                    ProjectStatus.ACTIVE,
                    ProjectStatus.PAUSED,
                    ProjectStatus.VERIFYING,
                    ProjectStatus.WAITING,
                    ProjectStatus.INITIALIZING,
                }:
                    raise RunConflict("only running/waiting/paused Projects can change status")
                if list_runs(conn, project_id, pending_only=True):
                    raise RunConflict(
                        "wait for Run cleanup before changing Project status"
                    )
                if status is not ProjectStatus.ACTIVE:
                    set_status(conn, project_id, status)
                # A repeated resume request must not requeue a running project.
                elif project.status is ProjectStatus.PAUSED:
                    scenario = self.scenarios.get(project.project_type)
                    validate_resume = getattr(scenario, "validate_resume", None)
                    if callable(validate_resume):
                        validate_resume(conn, project)
                    enqueue(conn, project_id)
                else:
                    return project
        return self.detail(project_id)["project"]

    def delete(self, project_id):
        if self.coordinator:
            self.coordinator.delete_project(project_id)
        else:
            with self.mutation(project_id) as (conn, project):
                if list_runs(conn, project_id):
                    raise RunConflict("Dispatcher is required to reclaim this Project")
                after_delete = delete_project(
                    conn, self.scenarios.get(project.project_type), project
                )
            if callable(after_delete):
                after_delete()
