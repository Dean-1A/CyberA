"""Business Run records. Callers lock Project before changing its Run frontier."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jsonschema
from dispatcher_contracts import AgentRunSpecV1, ResultCallback, Run, canonical_sha256
from sqlalchemy import insert, select, update
from sqlalchemy.engine import Connection

from cyber_agent.core.projects.models import (
    FINISHED_PROJECT_STATUSES,
    Project,
    ProjectStatus,
)
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.models import (
    PENDING_STATUSES,
    TERMINAL_STATUSES,
    ProjectRun,
    RunDraft,
)
from cyber_agent.persistence.database import row_model, utc_now
from cyber_agent.persistence.scope import project_scope
from cyber_agent.persistence.tables import project_runs

# A worker that lost its attempt may still publish a late environment while
# provisioning returns. Past this window a Run without one never gets one.
ENVIRONMENT_SETTLE_AFTER = timedelta(hours=6)
_ACTIVE_ATTEMPTS = frozenset({"leased", "provisioning", "running"})


def environment_settled(remote: Run) -> bool:
    finished = remote.finished_at or remote.updated_at
    if finished.tzinfo is None:
        finished = finished.replace(tzinfo=UTC)
    return (
        remote.status.value in TERMINAL_STATUSES
        and not any(a.environment_id for a in remote.attempts)
        and not any(a.status.value in _ACTIVE_ATTEMPTS for a in remote.attempts)
        and utc_now() - finished >= ENVIRONMENT_SETTLE_AFTER
    )


class RunNotFound(LookupError):
    code = "run_not_found"


class RunConflict(ValueError):
    code = "run_conflict"


def _local_schema_refs(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if (
                key in {"$ref", "$dynamicRef"}
                and isinstance(item, str)
                and not item.startswith("#")
            ):
                raise RunConflict("result schema references must be local")
            _local_schema_refs(item)
    elif isinstance(value, list):
        for item in value:
            _local_schema_refs(item)


def _run_model(row) -> ProjectRun:
    # llm_model_id / browser_access columns copy spec values the model derives itself.
    values = dict(row)
    values.pop("llm_model_id", None)
    values.pop("browser_access", None)
    return row_model(ProjectRun, values)


def get_run(conn: Connection, run_id: str, *, lock: bool = False) -> ProjectRun:
    query = select(project_runs).where(
        project_scope(conn, project_runs.c.project_id), project_runs.c.run_id == run_id
    )
    if lock:
        query = query.with_for_update()
    row = conn.execute(query).mappings().one_or_none()
    if row is None:
        raise RunNotFound("business Run does not exist")
    return _run_model(row)


def lock_run(conn: Connection, run_id: str) -> tuple[Project, ProjectRun]:
    original = get_run(conn, run_id)
    project = get_project(conn, original.project_id, lock=True)
    run = get_run(conn, run_id, lock=True)
    project.require_type(run.scenario)
    return project, run


def _runs_query(conn, columns, project_id, *, pending_only, include_reports):
    """The one filter and order shared by full Runs and their state columns."""
    query = select(*columns).where(project_scope(conn, project_runs.c.project_id))
    # Reports have their own lifecycle and never join the investigation frontier.
    if not include_reports:
        query = query.where(project_runs.c.task_kind != "report")
    if project_id is not None:
        query = query.where(project_runs.c.project_id == project_id)
    if pending_only:
        query = query.where(project_runs.c.status.in_(sorted(PENDING_STATUSES)))
    return query.order_by(project_runs.c.created_at, project_runs.c.run_id)


def list_runs(
    conn: Connection, project_id: str | None = None, *, pending_only: bool = False,
    include_reports: bool = False,
) -> list[ProjectRun]:
    query = _runs_query(
        conn, (project_runs,), project_id,
        pending_only=pending_only, include_reports=include_reports,
    )
    return [_run_model(row) for row in conn.execute(query).mappings()]


@dataclass(frozen=True)
class RunState:
    """A Run's scheduling state without its immutable RunSpec.

    Slot accounting runs on every coordinator tick for every active Project;
    parsing and re-hashing each frozen spec there dominated the tick.
    """

    run_id: str
    task_kind: str
    work_ref: str | None
    status: str
    context: dict[str, Any]
    llm_model_id: str | None
    browser_access: str | None = None
    finished_at: datetime | None = None


def list_run_states(conn: Connection, project_id: str) -> list[RunState]:
    """The rows and order of list_runs(project_id), reading only state columns."""
    query = _runs_query(
        conn,
        (
            project_runs.c.run_id,
            project_runs.c.task_kind,
            project_runs.c.work_ref,
            project_runs.c.status,
            project_runs.c.context_json,
            project_runs.c.llm_model_id,
            project_runs.c.browser_access,
            project_runs.c.finished_at,
        ),
        project_id,
        pending_only=False,
        include_reports=False,
    )
    rows = conn.execute(query).mappings()
    return [
        RunState(
            run_id=row["run_id"],
            task_kind=row["task_kind"],
            work_ref=row["work_ref"],
            status=row["status"],
            context=row["context_json"] or {},
            llm_model_id=row["llm_model_id"],
            browser_access=row["browser_access"],
            finished_at=row["finished_at"],
        )
        for row in rows
    ]


def require_report_ready(project: Project) -> None:
    """Report Runs work in the investigation workspace; start one only after
    the project has finished, never beside a live or paused investigation."""
    if project.status not in FINISHED_PROJECT_STATUSES:
        raise RunConflict(
            "项目结束（已完成、已超时或已失败）后才能生成报告，"
            "避免报告与调查同时写同一个工作区；"
            f"当前项目状态为 {project.status.value}。"
        )


def freeze_run(
    conn: Connection, project: Project, draft: RunDraft
) -> ProjectRun:
    # Revalidate even when a caller used model_copy() (which skips Pydantic validation).
    draft = RunDraft.model_validate(draft.model_dump(mode="json"))
    spec: AgentRunSpecV1 = draft.spec
    for tool in spec.result_tools:
        jsonschema.Draft202012Validator.check_schema(tool.input_schema)
        _local_schema_refs(tool.input_schema)
    if (
        spec.correlation.project_id != project.id
        or spec.correlation.scenario != project.project_type.value
    ):
        raise RunConflict("RunSpec does not belong to this Project/scenario")
    if not spec.correlation.task_kind or len(spec.correlation.task_kind) > 32:
        raise RunConflict("business Run requires a bounded task_kind")
    if len(spec.worker_profile) > 128:
        raise RunConflict("business worker profile exceeds 128 characters")
    current = get_project(conn, project.id, lock=True)
    if spec.correlation.task_kind == "report":
        require_report_ready(current)
    elif current.status is not ProjectStatus.ACTIVE:
        raise RunConflict("Project is not active")
    existing = (
        conn.execute(
            select(project_runs).where(
                project_scope(conn, project_runs.c.project_id),
                project_runs.c.run_id == spec.run_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if existing is not None:
        saved = _run_model(existing)
        if (
            saved.spec_sha256 != canonical_sha256(spec)
            or saved.context != draft.context
            or saved.work_ref != draft.work_ref
        ):
            raise RunConflict("stable Run id already has different immutable content")
        return saved
    now = utc_now()
    conn.execute(
        insert(project_runs).values(
            run_id=spec.run_id,
            project_id=project.id,
            scenario=project.project_type.value,
            work_ref=draft.work_ref,
            task_kind=spec.correlation.task_kind,
            worker_profile=spec.worker_profile,
            status="queued",
            spec_json=spec.model_dump(mode="json"),
            spec_sha256=canonical_sha256(spec),
            llm_model_id=spec.llm_model_id,
            browser_access=spec.execution.browser_access,
            context_json=draft.context,
            created_at=now,
            updated_at=now,
        )
    )
    return get_run(conn, spec.run_id)


def record_committing(
    conn: Connection, run: ProjectRun, callback: ResultCallback
) -> None:
    # A result can beat the last status poll. The callback has no billing
    # counters, so request a final observation even if the environment is known.
    # Report runs are accounted for separately by their own run kind.
    context = dict(run.context)
    if run.task_kind != "report" and not isinstance(context.get("historical_import"), dict):
        context["usage_sync_pending"] = True
    conn.execute(
        update(project_runs)
        .where(
            project_scope(conn, project_runs.c.project_id),
            project_runs.c.run_id == run.run_id,
        )
        .values(
            status="result_committing",
            context_json=context,
            submission_id=callback.submission_id,
            payload_hash=callback.payload_sha256,
            result_json=callback.result.model_dump(mode="json"),
            error_detail=None,
            updated_at=utc_now(),
        )
    )


def finish_run(conn: Connection, run_id: str, status: str) -> None:
    if status not in TERMINAL_STATUSES:
        raise ValueError("finish_run requires a terminal state")
    conn.execute(
        update(project_runs)
        .where(
            project_scope(conn, project_runs.c.project_id),
            project_runs.c.run_id == run_id,
        )
        .values(
            status=status,
            updated_at=utc_now(),
            finished_at=utc_now(),
            error_detail=None,
        )
    )


def record_error(
    conn: Connection, run_id: str, code: str, *, create_error: bool = False
) -> None:
    values = {"error_detail": code[:4000], "updated_at": utc_now()}
    if create_error:
        values["status"] = "create_error"
    conn.execute(
        update(project_runs)
        .where(
            project_scope(conn, project_runs.c.project_id),
            project_runs.c.run_id == run_id,
            project_runs.c.status.in_(sorted(PENDING_STATUSES - {"result_committing"})),
        )
        .values(**values)
    )


_USAGE_COUNTERS = frozenset(
    {"input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "total_tokens"}
)


def _reported_usage(remote: Run, previous: dict | None) -> dict | None:
    usage = getattr(remote, "usage", None)
    if usage is None:
        return None
    # Run supplies an all-zero default even when a response omitted usage.
    # An explicit zero is a measurement. Defaults and a cache rate alone are not.
    values = usage.model_dump(mode="json") if hasattr(usage, "model_dump") else dict(usage)
    fields = getattr(usage, "model_fields_set", values)
    if _USAGE_COUNTERS.isdisjoint(fields):
        return None
    if isinstance(previous, dict):
        # Counters are cumulative. Keep the last measurement for omitted
        # components instead of charging only the fields in the last poll.
        for key in _USAGE_COUNTERS.difference(fields):
            if key in previous:
                values[key] = previous[key]
    return values


def observe_run(conn: Connection, local: ProjectRun, remote: Run) -> None:
    if remote.id != local.run_id or remote.spec_sha256 != local.spec_sha256:
        raise RunConflict("Dispatcher Run identity/hash mismatch")
    if remote.correlation is not None and remote.correlation != local.spec.correlation:
        raise RunConflict("Dispatcher correlation mismatch")
    environment_id = next(
        (a.environment_id for a in reversed(remote.attempts) if a.environment_id), None
    )
    values = {"updated_at": utc_now(), "event_count": remote.event_count}
    context = dict(local.context)
    if local.spec.execution.browser_access == "project":
        context["browser_release_pending"] = remote.browser_released is not True
    if remote.budget is not None:
        context["budget"] = remote.budget.model_dump(mode="json")
    usage = _reported_usage(remote, context.get("usage"))
    if usage is not None:
        context["usage"] = usage
        if remote.status.value in TERMINAL_STATUSES:
            context.pop("usage_sync_pending", None)
    if remote.resumed_from_session or any(a.session_id for a in remote.attempts):
        context["has_session_history"] = True
    if remote.input_context_budget is not None:
        context["model_input_context_budget"] = remote.input_context_budget
    if environment_settled(remote):
        context["environment_settled"] = True
    if (
        remote.status.value == "failed"
        and local.status
        not in {
            "succeeded",
            "result_committing",
        }
        and not local.context.get("quota_no_alternative")
    ):
        code = remote.error_code or (
            remote.attempts[-1].error_code if remote.attempts else None
        )
        detail = remote.error_detail or (
            remote.attempts[-1].error_detail if remote.attempts else None
        )
        if code:
            context["dispatcher_error_code"] = code
            values["error_detail"] = detail or code
    if context != local.context:
        values["context_json"] = context
    if environment_id:
        values["environment_id"] = environment_id
    # Only our accepted callback may make the business Run succeed. Never undo a
    # callback commit because a queued/running poll response arrived late.
    if local.status not in TERMINAL_STATUSES and local.status != "result_committing":
        if remote.status.value == "succeeded":
            values["error_detail"] = "remote_succeeded_without_business_result"
        else:
            values["status"] = remote.status.value
            if remote.status.value in TERMINAL_STATUSES:
                values["finished_at"] = utc_now()
    conn.execute(
        update(project_runs)
        .where(
            project_scope(conn, project_runs.c.project_id),
            project_runs.c.run_id == local.run_id,
        )
        .values(**values)
    )
