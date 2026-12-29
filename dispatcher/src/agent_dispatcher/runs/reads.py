"""Run read views and live environment lookup; no execution state transitions."""

from sqlalchemy import case, func, select

from agent_dispatcher.persistence import (
    agent_run_attempts,
    agent_run_events,
    agent_runs,
)
from agent_dispatcher.runs.views import run_view


def get_runs(database, run_ids, *, client_id):
    if not run_ids:
        return []
    with database.connection() as conn:
        # Client read views (get/get_many) span namespaces sharing
        # this database; the client credential is the boundary.
        query = select(agent_runs).where(agent_runs.c.id.in_(run_ids))
        if client_id is not None:
            query = query.where(agent_runs.c.client_id == client_id)
        rows = {row["id"]: row for row in conn.execute(query).mappings()}
        if not rows:
            return []
        allowed_ids = list(rows)
        attempts = (
            conn.execute(
                select(agent_run_attempts)
                .where(agent_run_attempts.c.run_id.in_(allowed_ids))
                .order_by(agent_run_attempts.c.run_id, agent_run_attempts.c.attempt)
            )
            .mappings()
            .all()
        )
        observability = (
            conn.execute(
                select(
                    agent_run_events.c.run_id,
                    func.count().label("event_count"),
                    func.max(agent_run_events.c.model).label("model"),
                    func.sum(agent_run_events.c.input_tokens).label("input_tokens"),
                    func.sum(agent_run_events.c.output_tokens).label("output_tokens"),
                    func.sum(agent_run_events.c.cache_read_tokens).label(
                        "cache_read_tokens"
                    ),
                    func.sum(agent_run_events.c.cache_write_tokens).label(
                        "cache_write_tokens"
                    ),
                    func.max(
                        case(
                            (
                                agent_run_events.c.kind == "session_resumed",
                                agent_run_events.c.attempt,
                            ),
                            else_=None,
                        )
                    ).label("resumed_attempt"),
                )
                .where(agent_run_events.c.run_id.in_(allowed_ids))
                .group_by(agent_run_events.c.run_id)
            )
            .mappings()
            .all()
        )
    by_attempts = {run_id: [] for run_id in allowed_ids}
    for attempt in attempts:
        by_attempts[attempt["run_id"]].append(attempt)
    by_observability = {row["run_id"]: row for row in observability}
    empty = dict.fromkeys(
        (
            "event_count",
            "model",
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_write_tokens",
            "resumed_attempt",
        )
    )
    return [
        run_view(
            rows[run_id],
            by_attempts[run_id],
            by_observability.get(run_id, empty),
        )
        for run_id in run_ids
        if run_id in rows
    ]


def last_session(database, namespace, run_id, *, client_id):
    with database.connection() as conn:
        run_row = (
            conn.execute(
                select(agent_runs).where(
                    agent_runs.c.namespace == namespace,
                    agent_runs.c.id == run_id,
                )
            )
            .mappings()
            .one_or_none()
        )
        if run_row is None or run_row["client_id"] != client_id:
            return None
        rows = (
            conn.execute(
                select(agent_run_attempts)
                .where(
                    agent_run_attempts.c.run_id == run_id,
                    agent_run_attempts.c.session_id.is_not(None),
                )
                .order_by(agent_run_attempts.c.attempt.desc())
            )
            .mappings()
            .all()
        )
    if not rows:
        return None
    return int(rows[0]["attempt"]), str(rows[0]["session_id"])
