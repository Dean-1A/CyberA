"""Checkpoint transitions for budgeted Investigation runs, not a second scheduler."""

from sqlalchemy import update

from cyber_agent.core.model_settings import load_settings
from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.core.runs.repository import get_run, list_runs
from cyber_agent.persistence.tables import project_runs
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE_KINDS


def execution(intent):
    return intent.get("execution_json") or {}


def set_execution(conn, project_id, intent_id, **changes):
    current = repo.record(conn, repo.intents, project_id, intent_id)
    value = {**execution(current), **changes}
    conn.execute(
        update(repo.intents)
        .where(repo.intents.c.project_id == project_id, repo.intents.c.id == intent_id)
        .values(execution_json=value)
    )
    return value


def checkpoint(
    conn, project_id, run, summary, *, artifacts=(), outcome="budget_exhausted"
):
    current = repo.record(conn, repo.intents, project_id, run.work_ref)
    set_execution(
        conn,
        project_id,
        run.work_ref,
        checkpoint=summary,
        artifact_paths=list(artifacts),
        outcome=outcome,
        last_conclude_run_id=run.run_id
        if run.task_kind.endswith("_conclude")
        else None,
        awaiting_replan=True,
    )
    conn.execute(
        update(repo.intents)
        .where(
            repo.intents.c.project_id == project_id, repo.intents.c.id == run.work_ref
        )
        .values(
            concluded_at=None,
            claimed_run_id=None,
            worker=None,
            last_heartbeat_at=None,
        )
    )
    repo.advance_frontier(conn, project_id, source_kind="step", source_id=run.work_ref)
    return current


def validate_resume(conn, project_id, ids):
    for intent_id in ids:
        intent = repo.record(conn, repo.intents, project_id, intent_id)
        if (
            intent["concluded_at"] is not None
            or intent["claimed_run_id"] is not None
            or not execution(intent).get("awaiting_replan")
        ):
            raise repo.SolvingConflict(
                "resume requires an unclaimed Intent awaiting replanning"
            )
        _, state = repo.scope(conn, project_id)
        if intent.get("sub_goal_id"):
            from cyber_agent.scenarios.investigation.fgs.graph import (
                require_open_subgoal,
            )

            require_open_subgoal(conn, project_id, intent["sub_goal_id"])
        from cyber_agent.scenarios.investigation.fgs.graph import dependency_blocks

        blocks = dependency_blocks(
            intent,
            {row["id"]: row for row in repo.rows(conn, repo.intents, project_id)},
        )
        if blocks:
            raise repo.SolvingConflict(
                "resume waits until dependency Steps conclude: "
                + ", ".join(block["id"] for block in blocks)
            )
        parent_id = execution(intent).get("last_execution_run_id")
        if (
            not parent_id
            or get_run(conn, parent_id).context.get("goal_id")
            != state["active_goal_id"]
        ):
            raise repo.SolvingConflict("Intent belongs to another Goal")


def resume(
    conn, project_id, ids, reason, *, requires_browser=None, fresh_session=False
):
    _, state = repo.scope(conn, project_id, lock=True)
    if requires_browser is not None and type(requires_browser) is not bool:
        raise repo.SolvingConflict("requires_browser must be a boolean")
    if type(fresh_session) is not bool:
        raise repo.SolvingConflict("fresh_session must be a boolean")
    validate_resume(conn, project_id, ids)
    from cyber_agent.scenarios.investigation import browser_policy

    for run in list_runs(conn, project_id):
        if run.work_ref in ids and (
            run.status in PENDING_STATUSES or browser_policy.release_pending(run)
        ):
            raise repo.SolvingConflict("resume waits for the previous execution and browser release")
    for intent_id in ids:
        current_intent = repo.record(conn, repo.intents, project_id, intent_id)
        if (
            execution(current_intent).get("outcome") == "needs_browser"
            and requires_browser is None
            and current_intent.get("requires_browser") is False
        ):
            raise repo.SolvingConflict("Step requested browser access; Decide must explicitly grant it before resume")
        updates = {}
        if requires_browser is not None:
            updates["requires_browser"] = requires_browser
        if updates:
            conn.execute(
                update(repo.intents)
                .where(repo.intents.c.project_id == project_id, repo.intents.c.id == intent_id)
                .values(**updates)
            )
        current = execution(repo.record(conn, repo.intents, project_id, intent_id))
        # A session the model layer kept rejecting — or one Decide explicitly
        # resets via fresh_session=True — is not replayed: the workspace and
        # artifacts persist in the project environment, the dead-end history does not.
        start_fresh = bool(current.get("session_unusable")) or fresh_session
        set_execution(
            conn,
            project_id,
            intent_id,
            segment=current.get("segment", 0) + 1,
            awaiting_replan=False,
            blocked=False,
            outcome=None,
            resume_reason=reason,
            session_unusable=False,
            resume_from=None
            if start_fresh
            else current.get("last_conclude_run_id")
            or current.get("last_execution_run_id"),
        )
    # Called from Decide's resume_steps; its own decision must not self-wake it.


def abandon_settlement(
    conn, project_id, run, note, *, outcome="settlement_failed", session_unusable=False
):
    """Return a slot that spent its retries to Decide instead of failing the Project.

    ``session_unusable`` marks a session the model layer keeps rejecting, so the
    next ``resume`` starts a fresh session rather than replaying that history.
    """
    if run.task_kind in DECIDE_KINDS:
        repo.clear_reason(conn, project_id, run_id=run.run_id)
        repo.advance_frontier(conn, project_id)
    else:
        checkpoint(conn, project_id, run, note, outcome=outcome)
        if session_unusable:
            set_execution(conn, project_id, run.work_ref, session_unusable=True)
    conn.execute(
        update(project_runs)
        .where(project_runs.c.run_id == run.run_id)
        .values(context_json={**run.context, "yield_handled": True, "checkpoint": note})
    )
    repo.defer_reason(
        conn,
        project_id,
        load_settings(conn).agent_runtime.min_reason_interval_seconds,
    )


def consume_settlement_yields(conn, project_id, goal_id):
    """A settlement never recursively spawns another settlement."""
    for run in list_runs(conn, project_id):
        if (
            run.status != "yielded"
            or not run.task_kind.endswith("_conclude")
            or run.context.get("yield_handled")
            or run.context.get("goal_id") != goal_id
        ):
            continue
        note = "收口预算已耗尽；已持久化的工具结果和工件仍保留。请读取原会话/工件后决定续跑或换路，不能据此声称已完成目标。"
        if run.task_kind in DECIDE_KINDS:
            repo.clear_reason(conn, project_id, run_id=run.run_id)
            repo.advance_frontier(conn, project_id)
        else:
            intent = repo.record(conn, repo.intents, project_id, run.work_ref)
            if intent["claimed_run_id"] == run.run_id:
                checkpoint(conn, project_id, run, note)
        conn.execute(
            update(project_runs)
            .where(project_runs.c.run_id == run.run_id)
            .values(
                context_json={**run.context, "yield_handled": True, "checkpoint": note}
            )
        )
        repo.defer_reason(
            conn,
            project_id,
            load_settings(conn).agent_runtime.min_reason_interval_seconds,
        )
