"""Shared platform-computed exploration saturation checks.

Platform-computed, not model-claimed: no Step is still open, and the last
``window`` concluded Steps added no new signal (e.g. in-scope target assets,
surfaces, or findings). Checkpointed unfinished Steps stay open, so
"tried but not finished" never counts as converged.
"""

from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.scenarios.investigation import budgeting, findings
from cyber_agent.scenarios.investigation import repository as repo


def preview(items, shown=10):
    more = f"; +{len(items) - shown} more" if len(items) > shown else ""
    return "; ".join(items[:shown]) + more


def _single_subgoal_diversity_gap(
    conn, project_id, goal_id, recent, window, *, extra_unexplored=None
):
    """Prevent false convergence when the whole saturation window was spent on a
    single SubGoal while another distinct open SubGoal or untested in-scope
    target asset still remains.

    ``risk_coverage`` ``needs_followup`` entries are intentionally excluded so
    risk coverage stays purely informational and ``completed_with_unverified_gaps``
    remains reachable.
    """
    if window < 2 or len(recent) < window:
        return None
    subgoal_ids = {s.get("sub_goal_id") for s in recent}
    if len(subgoal_ids) != 1:
        return None
    only_sg = next(iter(subgoal_ids))
    if not only_sg:
        return None

    reasons: list[str] = []
    try:
        other_open = [
            sg["id"]
            for sg in repo.rows(conn, repo.subgoals, project_id)
            if sg.get("goal_id") == goal_id
            and sg.get("status") == "open"
            and sg.get("id") != only_sg
        ]
        if other_open:
            reasons.append(
                f"{len(other_open)} other open SubGoal(s): {preview(other_open, 5)}"
            )
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise

    if callable(extra_unexplored):
        extra = extra_unexplored(conn, project_id, goal_id)
        if extra:
            reasons.extend(extra)

    if not reasons:
        return None
    return (
        f"last {window} concluded Steps all belonged to single SubGoal {only_sg} "
        f"while unexplored surfaces/SubGoals remain ({'; '.join(reasons)})"
    )


def saturation_gaps(
    conn,
    project_id,
    goal_id,
    window,
    *,
    extra_checks=(),
    counted_steps=None,
    extra_unexplored=None,
):
    """Return reasons exploration has not converged yet; empty means converged.

    Each item in ``extra_checks`` is a callable ``(conn, project_id, goal_id, since, window)``
    returning an optional gap string (or ``None``/empty string when no new signal).
    ``counted_steps``, when given, is the set of Step IDs that may fill the
    window (e.g. those that recorded ledger work); other Steps are skipped.
    """
    steps = [
        intent
        for intent in repo.rows(conn, repo.intents, project_id)
        if intent["goal_id"] in {None, goal_id}
        and not budgeting.execution(intent).get("abandoned")
    ]
    open_steps = [s["id"] for s in steps if s["concluded_at"] is None]
    if open_steps:
        return [
            f"{len(open_steps)} Step(s) still open — conclude, resume or abandon "
            f"each: {preview(open_steps)}"
        ]
    # Intents born with a target (goal completion, reopen feedback) conclude at
    # creation and did no exploration; only executed Steps fill the window.
    executed = [s for s in steps if s["concluded_at"] != s["created_at"]]
    if counted_steps is not None:
        executed = [s for s in executed if s["id"] in counted_steps]
    recent = sorted(executed, key=lambda s: s["concluded_at"])[-window:]
    if len(recent) < window:
        return [f"only {len(recent)} concluded Step(s), need at least {window}"]
    since = min(s["created_at"] for s in recent)
    gaps = []
    for check in extra_checks:
        gap = check(conn, project_id, goal_id, since, window)
        if gap:
            gaps.append(gap)
    new_findings = findings.reported_since(conn, project_id, goal_id, since)
    if new_findings:
        gaps.append(
            f"{new_findings} finding(s) first reported during the last {window} Steps"
        )
    diversity_gap = _single_subgoal_diversity_gap(
        conn,
        project_id,
        goal_id,
        recent,
        window,
        extra_unexplored=extra_unexplored,
    )
    if diversity_gap:
        gaps.append(diversity_gap)
    return gaps
