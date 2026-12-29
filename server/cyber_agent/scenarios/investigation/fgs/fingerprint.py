"""Cheap content fingerprint of every table the heat projection reads.

Decide-side FGS writes (SubGoal summaries, Step planning, checkpoints) do not
advance frontier_revision, so a revision alone cannot key a derived view. Each
table is summarised by aggregates that move on insert, status change, or edit;
nothing here reads a row body.
"""

from sqlalchemy import Text, cast, func, select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo


def _rows(conn, table, project_id, *columns, group_by=None):
    query = select(*columns).where(table.c.project_id == project_id)
    if group_by is not None:
        query = query.group_by(group_by).order_by(group_by)
    return [list(row) for row in conn.execute(query)]


def _count_max_pk(conn, table, project_id):
    return _rows(
        conn, table, project_id,
        func.count(), func.coalesce(func.max(table.c.pk_id), 0),
    )


def source_fingerprint(conn, project_id):
    """JSON-serialisable aggregates read inside the caller's snapshot."""
    goals, subgoals, intents, facts = repo.goals, repo.subgoals, repo.intents, repo.facts
    return {
        "goals": _rows(
            conn, goals, project_id, goals.c.status, func.count(),
            func.max(goals.c.pk_id), group_by=goals.c.status),
        # updated_at moves on every SubGoal edit, summary, status change and reopen.
        "subgoals": _rows(
            conn, subgoals, project_id, subgoals.c.status, func.count(),
            func.max(subgoals.c.pk_id), func.max(subgoals.c.updated_at),
            group_by=subgoals.c.status),
        # Steps carry checkpoints and abandonment in execution_json, which has no
        # timestamp: its stored length moves with them.
        "intents": _rows(
            conn, intents, project_id,
            func.count(), func.coalesce(func.max(intents.c.pk_id), 0),
            func.count(intents.c.concluded_at), func.max(intents.c.concluded_at),
            func.count(intents.c.claimed_run_id), func.max(intents.c.last_heartbeat_at),
            func.coalesce(func.sum(func.length(cast(intents.c.execution_json, Text))), 0)),
        "facts": _rows(
            conn, facts, project_id,
            func.count(), func.coalesce(func.max(facts.c.pk_id), 0),
            func.count(facts.c.withdrawn_at)),
        "edges": _count_max_pk(conn, repo.edges, project_id),
        "intent_assets": _count_max_pk(conn, t.investigation_intent_assets, project_id),
        "fact_assets": _count_max_pk(conn, t.investigation_fact_assets, project_id),
        "fact_observations": _count_max_pk(conn, t.investigation_fact_observations, project_id),
    }
