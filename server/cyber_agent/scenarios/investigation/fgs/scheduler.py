"""Decide/Execute admission with optional binding-specific Decide readiness."""

import inspect
import logging

from sqlalchemy.exc import OperationalError, ProgrammingError, SQLAlchemyError

from cyber_agent.core.model_settings import load_settings
from cyber_agent.core.projects.models import ProjectStatus
from cyber_agent.core.projects.repository import set_status
from cyber_agent.core.runs.model_faults import quota_failed
from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import (
    browser_policy,
    budgeting,
    capability_flags,
    runtime_telemetry,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import graph
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
)
from cyber_agent.scenarios.investigation.fgs.policy import (
    QUIET_HEARTBEAT_SECONDS,
    QUIET_WAKE_TRIGGERS,
    allocate,
)

logger = logging.getLogger(__name__)


def stall_recheck_due(last_reason, now, min_interval_seconds):
    """Stall guard: time since the last Decide finished.

    With nothing open/running/drafted and the reason debounce already
    elapsed, reconcile re-dispatches Decide once this returns True, so a
    zero-Step Decide that waits on external events cannot idle forever.
    """
    if last_reason is None:
        return False
    finished = last_reason.finished_at or last_reason.updated_at
    return finished is not None and (
        (now - finished).total_seconds() >= min_interval_seconds
    )


def _has_pending_blocked_step_event(conn, project_id, checkpoint_revision, intent_rows):
    if not intent_rows:
        return False
    blocked_ids = {
        intent["id"]
        for intent in intent_rows
        if intent.get("concluded_at") is None
        and (
            budgeting.execution(intent).get("awaiting_replan")
            or budgeting.execution(intent).get("blocked")
        )
    }
    if not blocked_ids:
        return False
    if not repo.has_pending_trigger(conn, project_id, checkpoint_revision, ("step",)):
        return False
    pending = repo.pending_triggers(
        conn, project_id, checkpoint_revision, limit=None
    )
    return any(
        event.get("kind") == "step" and event.get("id") in blocked_ids
        for event in pending
    )


def quiet_skip(
    conn,
    project_id,
    state,
    last_reason,
    active_execute,
    *,
    max_execute=None,
    has_claimable_steps=None,
    intent_rows=None,
):
    """Quiet-mode skip check: hold back an event-driven Decide while Execute work
    is in flight and the open-goal set is unchanged since the last successful
    Decide. Events stay pending, so the next real Decide still sees all of them.

    Hints, new Findings, recoveries, chain opportunities, blocked/awaiting_replan
    Steps, and idle execute slots with an empty queue after a Step event always
    wake Decide; routine fact events from a still-running worker do not trigger
    an under-filled pool wake storm. Deferred events wake Decide once
    QUIET_HEARTBEAT_SECONDS have passed since the last Decide. Any doubt,
    including a failed check, plans as without Quiet Mode.
    """
    try:
        checkpoint_rev = state["reason_checkpoint_revision"]
        if (
            active_execute <= 0
            or checkpoint_rev is None
            or last_reason is None
            or last_reason.status != "succeeded"
            or state["reason_goal_fingerprint"] is None
            or stall_recheck_due(last_reason, utc_now(), QUIET_HEARTBEAT_SECONDS)
            or repo.has_pending_trigger(
                conn,
                project_id,
                checkpoint_rev,
                QUIET_WAKE_TRIGGERS,
            )
            or _has_pending_blocked_step_event(
                conn, project_id, checkpoint_rev, intent_rows
            )
            or (
                max_execute is not None
                and active_execute < max_execute
                and not has_claimable_steps
                and repo.has_pending_trigger(
                    conn, project_id, checkpoint_rev, ("step",)
                )
            )
        ):
            return False
        return state["reason_goal_fingerprint"] == repo.open_goal_fingerprint(
            conn, project_id, state["active_goal_id"]
        )
    except SQLAlchemyError:
        raise  # The transaction is no longer trustworthy; reconcile retries.
    except Exception:
        logger.exception("Quiet Mode check failed for %s; Decide runs", project_id)
        return False


def conclude_slots(runs, intent_rows):
    """Classify open Steps against their latest finished execution.

    Single source for scheduler admission and scenario.held_run_ids: `due`
    maps Step id to the succeeded/yielded execution awaiting its Conclude
    dispatch (first attempt or retry); `held` is the subset whose Conclude
    has not been dispatched at all, so that execution still occupies a slot
    reserved for its session-continuing replacement.
    """
    due, held = {}, set()
    for intent in intent_rows:
        if intent["concluded_at"] or budgeting.execution(intent).get("awaiting_replan"):
            continue
        segment = budgeting.execution(intent).get("segment", 0)
        executions, conclusions = [], []
        for run in runs:
            if (
                run.work_ref != intent["id"]
                or run.context.get("segment", 0) != segment
                or run.llm_model_id is None
            ):
                continue
            if run.task_kind == EXECUTE:
                executions.append(run)
            elif run.task_kind == EXECUTE_CONCLUDE:
                conclusions.append(run)
        if executions and executions[-1].status in {"succeeded", "yielded"}:
            due[intent["id"]] = executions[-1]
            if not conclusions:
                held.add(executions[-1].run_id)
    return due, held


def _isolated_browser_enabled(project, state) -> bool:
    """Resolve the per-project ``isolated_browser_contexts`` flag."""
    raw_flags = state.get("capability_flags_json") if isinstance(state, dict) else None
    project_caps = getattr(project, "capabilities", None)
    if project_caps is None:
        if isinstance(raw_flags, dict) and "isolated_browser_contexts" in raw_flags:
            return bool(raw_flags["isolated_browser_contexts"])
        return True
    return capability_flags.is_enabled(
        raw_flags,
        "isolated_browser_contexts",
        project_capabilities=project_caps,
    )


def _call_budget_hook(hook, conn, project, state, runs) -> bool:
    try:
        sig = inspect.signature(hook)
        params = list(sig.parameters.values())
    except (TypeError, ValueError):
        return bool(hook(conn, project, state, runs))
    if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
        return bool(hook(conn, project, state, runs))
    positional = [
        p
        for p in params
        if p.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    ]
    args = (conn, project, state, runs)
    return bool(hook(*args[: len(positional)]))


def _budget_exhausted(scenario, conn, project, state, runs=None) -> bool:
    """Optional soft gate for bindings that only permit reserved settlements.

    A binding with a combined limit check has already enforced the hard cap.
    """
    if isinstance(state, dict) and (
        state.get("budget_exhausted") is True
        or state.get("token_budget_exhausted") is True
    ):
        return True
    hook = getattr(scenario, "budget_exhausted", None)
    if hook is None and not callable(getattr(scenario, "enforce_project_limits", None)):
        # Preserve the independent budget hook of older Scenario implementations.
        hook = getattr(scenario, "is_budget_exhausted", None)
    if callable(hook):
        return _call_budget_hook(hook, conn, project, state, runs)
    return bool(hook)


def reconcile(scenario, conn, project, capacity, *, admit=None):
    project, state = repo.scope(conn, project.id, lock=True)
    check_limits = getattr(scenario, "enforce_project_limits", None)
    blocked = (
        check_limits(conn, project, state)
        if callable(check_limits)
        else scenario.expire_project(conn, project)
    )
    if blocked:
        return []
    if state["phase"] != "solving" or not state["active_goal_id"]:
        return []
    all_runs = list_runs(conn, project.id)
    runs = [
        run for run in all_runs
        if run.context.get("goal_id") == state["active_goal_id"]
    ]
    intent_rows = repo.rows(conn, repo.intents, project.id)
    intents = {intent["id"]: intent for intent in intent_rows}
    # Resolve a terminal quota fault even when effective pool capacity is zero.
    # Do not introduce a new all-models-unavailable waiting state.
    latest = {}
    for run in runs:
        latest[run.task_kind, run.work_ref, run.context.get("segment", 0)] = run
    continued = {run.spec.resume_session_from for run in runs}
    for run in latest.values():
        if not quota_failed(run) or run.run_id in continued:
            continue
        if run.task_kind != DECIDE and (
            run.work_ref not in intents or intents[run.work_ref]["concluded_at"]
        ):
            continue
        if scenario.quota_models(conn, project, run, admit) == []:
            return []
    from cyber_agent.scenarios.investigation.model_recovery import (
        budget_runs,
        recovery_boundary,
    )

    # Decide failure streaks reset at the last explicit recovery epoch; the
    # epoch is a plain aggregate-state read, so no failure-shape precondition.
    boundary = recovery_boundary(state)
    failures = 0
    for run in reversed([r for r in budget_runs(runs, boundary) if r.task_kind == DECIDE]):
        if run.status != "failed":
            break
        failures += int(not quota_failed(run))
    if failures >= scenario.config.max_scenario_attempts:
        set_status(conn, project.id, ProjectStatus.FAILED)
        return []
    selected = []
    due, held = conclude_slots(runs, intent_rows)

    def choose(kind, intent, resume=None):
        draft = scenario.draft_run(
            conn,
            project,
            state,
            runs,
            kind,
            intent,
            resume=resume,
            admit=admit,
            selected=selected,
        )
        if draft:
            selected.append(draft)
            return True
        return False

    def finish():
        current, _ = repo.scope(conn, project.id)
        if current.status is not ProjectStatus.ACTIVE:
            return []
        for draft in selected:
            scenario.claim_draft(conn, project, draft)
        return selected

    new_slots = max(0, capacity - len(held))
    settlement_only = _budget_exhausted(scenario, conn, project, state, all_runs)
    open_intents = [
        intent
        for intent in intent_rows
        if intent["concluded_at"] is None
        and intent["goal_id"] in {None, state["active_goal_id"]}
    ]
    for intent in open_intents:
        execution = due.get(intent["id"])
        if execution is None:
            continue
        parent_id = execution.run_id
        if parent_id in held:
            choose(EXECUTE_CONCLUDE, intent, parent_id)
        elif not settlement_only and new_slots > 0 and choose(EXECUTE_CONCLUDE, intent, parent_id):
            new_slots -= 1

    if settlement_only:
        return finish()

    decide_running = any(
        run.task_kind == DECIDE and run.status in PENDING_STATUSES for run in runs
    )
    runtime = load_settings(conn).agent_runtime
    waiting = (
        state["next_reason_at"] is not None and state["next_reason_at"] > utc_now()
    )
    changed = (
        state["reason_checkpoint_revision"] is None
        or state["frontier_revision"] > state["reason_checkpoint_revision"]
    )
    # Decide wakes on real graph events (facts, step handoffs, hints) or,
    # when nothing is open/running/drafted, once the reason debounce has
    # elapsed: the Stall guard. A Decide that closes with zero open
    # Steps while the Goal is unfinished gets re-dispatched until it adds
    # work or closes the Goal; idle is never a terminal state. Transient
    # gaps between Execute success and its Conclude dispatch must not wake
    # Decide early, hence the min-interval floor below.
    # Blocked successors stay open until Decide abandons or replaces them,
    # but they must not hold the project idle: abandon does not move the frontier.
    idle_open = [
        intent for intent in open_intents if not graph.idle_blocker(intent, intents)
    ]
    idle = (
        not decide_running
        and not idle_open
        and not any(
            run.status in PENDING_STATUSES and run.task_kind != DECIDE for run in runs
        )
        and not any(draft.spec.correlation.task_kind != DECIDE for draft in selected)
    )
    last_reason = next((r for r in reversed(runs) if r.task_kind == DECIDE), None)
    decide_due = (changed and not waiting) or bool(
        last_reason and quota_failed(last_reason)
    )
    if idle and waiting:
        wait_seconds = (state["next_reason_at"] - utc_now()).total_seconds()
        if wait_seconds > runtime.min_reason_interval_seconds:
            decide_due = True
    elif (
        idle
        and not decide_due
        and stall_recheck_due(
            last_reason, utc_now(), runtime.min_reason_interval_seconds
        )
    ):
        decide_due = True
    if state["reason_checkpoint_revision"] is None and not decide_running:
        decide_due = True

    project_limit = scenario.project_limit(conn)
    active_execute = sum(
        1
        for run in runs
        if run.status in PENDING_STATUSES
        and run.task_kind in {EXECUTE, EXECUTE_CONCLUDE}
    ) + len(held)
    active_subgoal_counts: dict[str, int] = {}
    for run in runs:
        if run.status in PENDING_STATUSES and run.task_kind in {
            EXECUTE,
            EXECUTE_CONCLUDE,
        }:
            sg = (run.context or {}).get("sub_goal_id") or (
                intents.get(run.work_ref) or {}
            ).get("sub_goal_id")
            if sg:
                active_subgoal_counts[sg] = active_subgoal_counts.get(sg, 0) + 1
    max_execute = (
        max(0, project_limit - 1) if project_limit >= 2 else project_limit
    )
    effective_max_execute = min(max_execute, active_execute + new_slots)
    isolated_enabled = _isolated_browser_enabled(project, state)
    browser_busy = bool(
        browser_policy.browser_holders(
            all_runs,
            intent_rows,
            active_goal_id=state["active_goal_id"],
            isolated_enabled=isolated_enabled,
        )
    )
    claimable_cache = None

    def get_claimable():
        nonlocal claimable_cache
        if claimable_cache is None:
            claimable_cache = list(
                graph.claimable_steps(
                    conn,
                    project.id,
                    state["active_goal_id"],
                    intent_rows=intent_rows,
                    active_subgoal_counts=active_subgoal_counts,
                )
            )
        return claimable_cache

    def has_dispatchable_claimable():
        for intent in get_claimable():
            mode = browser_policy.browser_mode_for(
                intent, isolated_enabled=isolated_enabled
            )
            if mode == "shared_project" and browser_busy:
                continue
            return True
        return False

    if (
        decide_due
        and not decide_running
        and "quiet_decide" in project.capabilities
        and state["decide_quiet_mode"]
        and quiet_skip(
            conn,
            project.id,
            state,
            last_reason,
            active_execute,
            max_execute=effective_max_execute,
            has_claimable_steps=has_dispatchable_claimable()
            if active_execute < effective_max_execute
            else None,
            intent_rows=intent_rows,
        )
    ):
        decide_due = False
    plan = allocate(
        new_slots=new_slots,
        project_limit=project_limit,
        active_execute=active_execute,
        decide_running=decide_running,
        decide_due=decide_due,
    )
    if plan.run_decide and choose(DECIDE, None):
        draft = selected[-1]
        cause = "idle" if idle and not changed else "frontier"
        draft.context["reason_cause"] = cause
        draft.context["trigger_sources"] = repo.pending_triggers(
            conn, project.id, state["reason_checkpoint_revision"]
        )
    remaining = plan.execute_slots
    candidates = list(get_claimable()) if remaining > 0 else []
    deprioritized_subgoals: list[str] = []
    deprioritized_branches: list[str] = []
    if remaining > 0 and len(candidates) >= 2 and runs:
        try:
            obs_by_run, prims_by_run, finds_by_run, facts_by_run = (
                runtime_telemetry.load_run_output_counts(conn, project.id, runs)
            )
            if any(
                m is not None
                for m in (obs_by_run, prims_by_run, finds_by_run, facts_by_run)
            ):
                efficiency = runtime_telemetry.compute_branch_efficiency(
                    runs,
                    observations_by_run=obs_by_run,
                    primitives_by_run=prims_by_run,
                    findings_by_run=finds_by_run,
                    facts_by_run=facts_by_run,
                )
                deprioritized_subgoals = efficiency["deprioritized_subgoals"]
                deprioritized_branches = efficiency["deprioritized_branches"]
                if deprioritized_subgoals or deprioritized_branches:
                    candidates = graph.rank_claimable_steps(
                        candidates,
                        deprioritized_subgoals=deprioritized_subgoals,
                        deprioritized_branches=deprioritized_branches,
                        active_subgoal_counts=active_subgoal_counts,
                    )
        except (OperationalError, ProgrammingError) as exc:
            if not repo.is_missing_table_error(exc):
                raise
    while remaining > 0 and candidates:
        picked_index = None
        for idx, intent in enumerate(candidates):
            mode = browser_policy.browser_mode_for(
                intent, isolated_enabled=isolated_enabled
            )
            shared_browser_step = mode == "shared_project"
            if shared_browser_step and browser_busy:
                continue  # Keep considering isolated/non-browser work; never start an idle LLM.
            if choose(EXECUTE, intent):
                remaining -= 1
                if shared_browser_step:
                    browser_busy = True
                picked_index = idx
                sg = intent.get("sub_goal_id")
                if sg:
                    active_subgoal_counts[sg] = active_subgoal_counts.get(sg, 0) + 1
                break
        if picked_index is None:
            break
        candidates.pop(picked_index)
        if remaining > 0 and len(candidates) > 1 and any(
            c.get("sub_goal_id") for c in candidates
        ):
            candidates = graph.rank_claimable_steps(
                candidates,
                deprioritized_subgoals=deprioritized_subgoals,
                deprioritized_branches=deprioritized_branches,
                active_subgoal_counts=active_subgoal_counts,
            )
    return finish()
