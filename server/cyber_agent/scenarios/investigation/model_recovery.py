"""Explicit recovery for projects with the model_recovery capability;
business Run history stays immutable."""

import json

from cyber_agent.core.projects.models import ProjectStatus
from cyber_agent.core.projects.repository import enqueue, get_project
from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.core.runs.repository import RunConflict, list_runs
from cyber_agent.scenarios.investigation import budgeting
from cyber_agent.scenarios.investigation import repository as repo

RECOVERY_EVENT = "model_recovery"
# Transport-layer fault kinds only. quota/auth kinds are deterministic and must
# not retry; business/executor codes never reach this whitelist.
RECOVERABLE_MODEL_KINDS = {"model_transient_error", "model_unknown"}
MODEL_FAULT_SOURCES = {"model_request", "healthcheck"}


def recover_project(service, project_id):
    if service.coordinator is None:
        raise RunConflict("Dispatcher is required for session recovery")
    with service.locks.for_project(project_id):
        with service.database.transaction() as conn:
            project = get_project(conn, project_id, lock=True)
            state, frontier = recovery_frontier(conn, project)
            scenario = service.scenarios.get(project.project_type)
            if scenario.binding.timed_out(project, scenario.configured_timeout(conn)):
                raise RunConflict("Project execution timeout is exhausted; cannot recover")
            expected = (state["frontier_revision"], [run.run_id for run in frontier])
        # Network/runtime checks never hold a database transaction.
        checks = service.coordinator.client.get_resume_checks(expected[1])
        validate_checks(frontier, checks)
        with service.database.transaction() as conn:
            project = get_project(conn, project_id, lock=True)
            state, current = recovery_frontier(conn, project)
            if expected != (state["frontier_revision"], [run.run_id for run in current]):
                raise RunConflict("Project changed during recovery checks; retry")
            repo.advance_frontier(
                conn, project_id, delay=0,
                source_kind=RECOVERY_EVENT, source_id=state["active_goal_id"],
            )
            repo.mark_recovery_boundary(conn, project_id)
            enqueue(conn, project_id)
    return service.detail(project_id)["project"]


def recoverable_model_failure(run):
    if run.status != "failed":
        return False
    code = run.context.get("dispatcher_error_code")
    if code in RECOVERABLE_MODEL_KINDS:
        try:
            fault = json.loads(run.error_detail or "")
        except (ValueError, TypeError):
            return False
        return isinstance(fault, dict) and fault.get("source") in MODEL_FAULT_SOURCES
    # worker_unhealthy is an unclassified probe failure (e.g. bad configuration);
    # the Dispatcher reports a silently killed probe as model_unknown instead.
    return False


def recoverable_unstarted_worker_failure(run):
    """A lease-expired Run with no events/session can safely start as a new Run."""
    return (
        run.status == "failed"
        and run.context.get("dispatcher_error_code") == "lease_expired"
        and run.event_count == 0
        and run.spec.resume_session_from is None
    )


def recoverable_failed_work(run):
    return recoverable_model_failure(run) or recoverable_unstarted_worker_failure(run)


def recovery_boundary(state):
    """Explicit recovery epoch: runs created after this instant count against
    the retry budget. Written once per recovery by recover_project; goals are
    sequential, so one project-scoped instant is equivalent to a per-goal
    event lookup."""
    return state.get("recovery_boundary_at")


def budget_runs(runs, boundary):
    return runs if boundary is None else [run for run in runs if run.created_at > boundary]


def recovery_frontier(conn, project):
    if "model_recovery" not in project.capabilities or project.status is not ProjectStatus.FAILED:
        raise RunConflict("only failed Projects with model recovery can recover model failures")
    _, state = repo.scope(conn, project.id)
    if state["phase"] != "solving" or not state["active_goal_id"]:
        raise RunConflict("Project has no active solving Goal")
    all_runs = list_runs(conn, project.id, include_reports=True)
    if any(run.status in PENDING_STATUSES for run in all_runs):
        raise RunConflict("wait for all Project Runs and reports to finish cleanup")
    intents = {i["id"]: i for i in repo.rows(conn, repo.intents, project.id)}
    latest = {}
    # list_runs yields created_at order, so the last write per slot is newest.
    for run in all_runs:
        if run.context.get("goal_id") != state["active_goal_id"] or run.task_kind == "report":
            continue
        if run.task_kind != "decide":
            intent = intents.get(run.work_ref)
            if not intent or intent["concluded_at"] or budgeting.execution(intent).get("segment", 0) != run.context.get("segment", 0):
                continue
        latest[run.task_kind, run.work_ref, run.context.get("segment", 0)] = run
    failed = [run for run in latest.values() if run.status == "failed"]
    blocked = [run for run in failed if not recoverable_failed_work(run)]
    if not failed or blocked:
        reasons = ", ".join(
            f"{run.run_id} ({run.context.get('dispatcher_error_code')})" for run in blocked
        )
        raise RunConflict(
            "latest failed work includes non-recoverable failures: "
            f"{reasons or 'no failed frontier work'}"
        )
    # Every retained frontier session that could be resumed must pass runtime checks,
    # including siblings cancelled by project cleanup and pending Conclude parents.
    frontier = [
        run for run in latest.values()
        if run.spec.llm_model_id is not None and run.event_count > 0
    ]
    if any(not run.environment_id for run in frontier):
        raise RunConflict("recovery requires each original execution environment")
    return state, frontier


def validate_checks(frontier, response):
    checks = response.get("checks", [])
    by_id = {check.get("run_id"): check for check in checks}
    if len(checks) != len(frontier) or set(by_id) != {run.run_id for run in frontier}:
        raise RunConflict("Dispatcher returned incomplete recovery checks")
    for run in frontier:
        check = by_id[run.run_id]
        if (
            check.get("recoverable") is not True
            or check.get("environment_id") != run.environment_id
            or not check.get("external_id")
            or not check.get("session_id")
        ):
            raise RunConflict(f"session cannot be recovered: {run.run_id}: {check.get('reason')}")
