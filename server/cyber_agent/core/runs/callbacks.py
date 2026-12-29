"""One callback protocol, including recoverable MySQL/external-store commits."""

from __future__ import annotations

import hmac
import logging
from collections.abc import Mapping
from types import MappingProxyType

import jsonschema
from dispatcher_contracts import (
    CallbackAck,
    ResultCallback,
    ResultPreflight,
    canonical_sha256,
)
from referencing import Registry
from sqlalchemy import select, update

from cyber_agent.core.errors import AuthenticationFailure, StateConflict
from cyber_agent.core.projects.locks import ProjectLocks
from cyber_agent.core.projects.models import (
    ProjectStatus,
)
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.models import TERMINAL_STATUSES
from cyber_agent.core.runs.repository import (
    RunConflict,
    finish_run,
    get_run,
    lock_run,
    record_committing,
)
from cyber_agent.core.scenarios import ScenarioRegistry
from cyber_agent.persistence.database import Database
from cyber_agent.persistence.scope import project_scope
from cyber_agent.persistence.tables import project_runs

LOG = logging.getLogger(__name__)


class ResultRejected(ValueError):
    """A business preflight rejection the Agent may fix before a durable commit."""


class ScenarioRunKind:
    """Stage Runs: the project's scenario judges and commits the business result."""

    def __init__(self, scenario):
        self.scenario = scenario

    def accepts_result(self, conn, project, run) -> bool:
        return project.status is ProjectStatus.ACTIVE

    def recovers_result(self, conn, project, run) -> bool:
        # Ordinary terminal-project work cannot accept a durable result again.
        return project.status not in {
            ProjectStatus.FAILED,
            ProjectStatus.TIMED_OUT,
            ProjectStatus.COMPLETED,
        }

    def validate_result(self, conn, project, run, result) -> None:
        self.scenario.validate_result(conn, project, run, result)

    def commit_external_result(self, project, run) -> None:
        self.scenario.commit_external_result(project, run)

    def accept_result(self, conn, project, run) -> None:
        self.scenario.accept_result(conn, project, run)


class ResultService:
    def __init__(
        self,
        database: Database,
        scenarios: ScenarioRegistry,
        locks: ProjectLocks,
        *,
        run_kinds: Mapping[str, object] | None = None,
    ):
        self.database, self.scenarios, self.locks = database, scenarios, locks
        # Composition-root handlers for task kinds outside any scenario (reports).
        self.run_kinds = MappingProxyType(dict(run_kinds or {}))

    def run_kind(self, project, run):
        """The one handler that gates, validates and commits this Run's result."""
        return self.run_kinds.get(run.task_kind) or ScenarioRunKind(
            self.scenarios.get(project.project_type)
        )

    def receive(self, callback: ResultCallback) -> CallbackAck:
        if not hmac.compare_digest(
            canonical_sha256(callback.result), callback.payload_sha256
        ):
            return CallbackAck(accepted=False, message="result payload hash mismatch")
        with self.database.connection() as conn:
            original = get_run(conn, callback.run_id)
        with self.locks.for_project(original.project_id):
            with self.database.transaction() as conn:
                project, run = lock_run(conn, callback.run_id)
                if callback.correlation != run.spec.correlation:
                    raise RunConflict(
                        "callback correlation does not match immutable RunSpec"
                    )
                if run.submission_id is not None:
                    if (run.submission_id, run.payload_hash) != (
                        callback.submission_id,
                        callback.payload_sha256,
                    ):
                        raise RunConflict("Run already contains a different submission")
                    if run.status == "succeeded":
                        return CallbackAck(accepted=True)
                    if run.status != "result_committing":
                        raise RunConflict("submission has an inconsistent commit state")
                else:
                    kind = self.run_kind(project, run)
                    if run.status in TERMINAL_STATUSES or not kind.accepts_result(
                        conn, project, run
                    ):
                        return CallbackAck(
                            accepted=False, message="Project or Run is no longer active"
                        )
                    rejection = self.judge(conn, project, run, kind, callback.result)
                    if rejection is not None:
                        return rejection
                    record_committing(conn, run, callback)
            # Any failure from here is retryable delivery/recovery, NOT an Agent repair:
            # submission identity/content are durable and must never be replaced.
            self.recover_run(callback.run_id)
            return CallbackAck(accepted=True)

    @staticmethod
    def judge(conn, project, run, kind, result) -> CallbackAck | None:
        """The one result check, shared by preflight and the durable callback.

        None means the result passes; otherwise the rejection to return.
        """
        tool = next(
            (t for t in run.spec.result_tools if t.name == result.tool_name), None
        )
        if tool is None:
            allowed = ", ".join(t.name for t in run.spec.result_tools)
            return CallbackAck(
                accepted=False,
                repairable=True,
                message=(
                    f"{result.tool_name} is not a result tool of this Run; "
                    f"finish with one of: {allowed}"
                ),
            )
        try:
            # Frozen schemas are trusted Server output; never fetch remote $refs.
            jsonschema.Draft202012Validator(
                tool.input_schema, registry=Registry()
            ).validate(result.arguments)
            kind.validate_result(conn, project, run, result)
        except jsonschema.ValidationError as exc:
            field = ".".join(map(str, exc.absolute_path)) or "$"
            return CallbackAck(
                accepted=False,
                repairable=True,
                message=(
                    f"{result.tool_name} arguments do not match its schema at "
                    f"{field}: {exc.message[:1000]}; fix them and call "
                    f"{result.tool_name} again"
                ),
            )
        except ResultRejected as exc:
            return CallbackAck(accepted=False, repairable=True, message=str(exc)[:4000])
        return None

    def preflight(self, request: ResultPreflight) -> CallbackAck:
        """Judge a result tool call exactly as receive would, storing nothing.

        Dispatcher asks before telling the Agent its result was recorded, so a
        repairable rejection reaches the Agent while it can still act on it.
        """
        with self.database.connection() as conn:
            try:
                run = get_run(conn, request.run_id)
                project = get_project(conn, run.project_id)
                project.require_type(run.scenario)
                if request.correlation != run.spec.correlation:
                    raise RunConflict(
                        "callback correlation does not match immutable RunSpec"
                    )
                if run.submission_id is not None:
                    if run.payload_hash == canonical_sha256(request.result):
                        return CallbackAck(accepted=True)
                    return CallbackAck(
                        accepted=False,
                        message="Run already contains a different submission",
                    )
                kind = self.run_kind(project, run)
                if run.status in TERMINAL_STATUSES or not kind.accepts_result(
                    conn, project, run
                ):
                    return CallbackAck(
                        accepted=False, message="Project or Run is no longer active"
                    )
                return self.judge(conn, project, run, kind, request.result) or (
                    CallbackAck(accepted=True)
                )
            finally:
                # Validators only read; the rollback keeps that a guarantee.
                conn.rollback()

    def recover_run(self, run_id: str) -> None:
        with self.database.connection() as conn:
            original = get_run(conn, run_id)
        with self.locks.for_project(original.project_id):
            with self.database.transaction() as conn:
                project, run = lock_run(conn, run_id)
                if run.status != "result_committing":
                    return
                kind = self.run_kind(project, run)
                if not kind.recovers_result(conn, project, run):
                    # Finalize the run but keep the durable submission for
                    # inspection instead of retrying on every recovery cycle.
                    finish_run(conn, run_id, "failed")
                    conn.execute(
                        update(project_runs)
                        .where(
                            project_scope(conn, project_runs.c.project_id),
                            project_runs.c.run_id == run_id,
                        )
                        .values(
                            error_detail=(
                                "result recovery aborted: project is "
                                f"{project.status.value}"
                            )
                        )
                    )
                    return
            # No MySQL connection or transaction is retained across this boundary.
            kind.commit_external_result(project, run)
            with self.database.transaction() as conn:
                project, current = lock_run(conn, run_id)
                if current.status == "succeeded":
                    return
                if (
                    current.status != "result_committing"
                    or current.payload_hash != run.payload_hash
                ):
                    raise RunConflict("durable result changed during recovery")
                kind.accept_result(conn, project, current)
                finish_run(conn, run_id, "succeeded")

    def recover_pending(self) -> None:
        with self.database.connection() as conn:
            # Parse and validate each result inside its own recovery boundary.
            pending = list(
                conn.execute(
                    select(project_runs.c.run_id)
                    .where(
                        project_scope(conn, project_runs.c.project_id),
                        project_runs.c.status == "result_committing",
                    )
                    .order_by(project_runs.c.created_at, project_runs.c.run_id)
                ).scalars()
            )
        for run_id in pending:
            try:
                self.recover_run(run_id)
            except Exception as exc:
                # Log identifiers only: driver/Agent exceptions may contain source or tokens.
                LOG.error(
                    "business result recovery deferred run=%s error=%s",
                    run_id,
                    type(exc).__name__,
                )


def authenticate_dispatcher(authorization, x_dispatcher_namespace, token, namespace):
    """Single check for every Dispatcher → Server callback: token, then namespace."""
    if authorization is None or not hmac.compare_digest(
        authorization.encode(), f"Bearer {token}".encode()
    ):
        raise AuthenticationFailure("invalid Dispatcher callback token")
    if x_dispatcher_namespace != namespace:
        raise StateConflict("Dispatcher namespace mismatch")
