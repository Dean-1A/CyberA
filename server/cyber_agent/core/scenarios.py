"""Static scenario ports. Only the app composition root imports implementations."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import Any, Protocol

from dispatcher_contracts import ResultSubmission
from sqlalchemy.engine import Connection

from cyber_agent.core.projects.models import (
    Project,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.core.runs.models import ProjectRun, RunDraft


class Scenario(Protocol):
    project_type: ProjectType

    def create_project(
        self, conn: Connection, project: Project, request: Mapping[str, Any]
    ) -> None: ...

    def after_create(self, project: Project, request: Mapping[str, Any]) -> None:
        """Side effects once the creating transaction has committed."""
        ...

    def project_detail(
        self, conn: Connection, project: Project
    ) -> Mapping[str, Any]: ...

    def project_heat(self, conn: Connection, project: Project) -> Any: ...

    def expire_project(self, conn: Connection, project: Project) -> bool:
        """Whether nothing may be dispatched now; ends a project at its deadline."""
        ...

    def admission_status(self, conn: Connection, project: Project) -> ProjectStatus:
        """The status a queued project starts in once admitted; no writes."""
        ...

    def advance_project(self, project: Project) -> None:
        """Trusted initialization/judge/enrichment work, outside MySQL transactions."""
        ...

    def held_run_ids(self, conn: Connection, project: Project) -> set[str]:
        """Succeeded Runs retaining admission until their continuation is reserved."""
        ...

    def run_is_active(
        self, conn: Connection, project: Project, run: ProjectRun
    ) -> bool:
        """Whether frozen business work is still applicable (e.g. Goal unchanged)."""
        ...

    def reconcile(
        self, conn: Connection, project: Project, capacity: int, *, admit=None
    ) -> Sequence[RunDraft]:
        """Reserve business work under the Project row lock. No network calls."""
        ...

    def validate_result(
        self,
        conn: Connection,
        project: Project,
        run: ProjectRun,
        result: ResultSubmission,
    ) -> None:
        """Authoritative preflight before persisting result_committing. No writes."""
        ...

    def commit_external_result(self, project: Project, run: ProjectRun) -> None:
        """Idempotent non-MySQL effects, after durable result identity is recorded."""
        ...

    def accept_result(
        self, conn: Connection, project: Project, run: ProjectRun
    ) -> None:
        """Commit business rows/reservations in the same transaction as Run success."""
        ...

    def release_run(
        self, conn: Connection, project: Project, run: ProjectRun
    ) -> None: ...

    def pause_project(self, conn: Connection, project: Project) -> None: ...

    def drain_control_requests(
        self, conn: Connection, project: Project
    ) -> list[tuple[str, str, str]]:
        """Worker control messages (run_id, kind, message) to deliver after commit."""
        ...

    def delete_project(self, conn: Connection, project: Project):
        """Delete business rows; optionally return a post-commit cleanup callable."""
        ...


class ScenarioRegistry:
    def __init__(self, scenarios: Iterable[Scenario]):
        adapters: dict[ProjectType, Scenario] = {}
        for scenario in scenarios:
            key = ProjectType(scenario.project_type)
            if key in adapters:
                raise ValueError(f"duplicate scenario registration: {key.value}")
            adapters[key] = scenario
        self._adapters = MappingProxyType(adapters)

    def get(self, project_type: ProjectType) -> Scenario:
        try:
            return self._adapters[project_type]
        except KeyError:
            raise ValueError(f"scenario is not enabled: {project_type}") from None

    @property
    def project_types(self) -> tuple[ProjectType, ...]:
        return tuple(self._adapters)
