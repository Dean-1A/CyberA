"""Durable result callbacks; transaction and Run-lock order belong to callers."""

import hashlib
import json
from datetime import timedelta

from dispatcher_contracts import AttemptStatus, RunStatus
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from agent_dispatcher.persistence import agent_run_attempts, agent_runs, callback_outbox
from agent_dispatcher.persistence.scope import run_scope
from agent_dispatcher.runs import rows as run_rows
from agent_dispatcher.runs.rows import DispatcherNotFound, DispatcherStateError


def mark_delivered(conn, delivery_id, namespace, now):
    outbox = (
        conn.execute(
            select(callback_outbox).where(
                run_scope(namespace, callback_outbox.c.run_id),
                callback_outbox.c.id == delivery_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if outbox is None:
        raise DispatcherNotFound("callback delivery does not exist")
    if outbox["status"] == "delivered":
        return
    conn.execute(
        update(callback_outbox)
        .where(callback_outbox.c.id == delivery_id)
        .values(status="delivered", delivered_at=now, last_error=None)
    )
    run_row = run_rows.run_row(conn, outbox["run_id"], namespace)
    conn.execute(
        update(agent_runs)
        .where(agent_runs.c.id == outbox["run_id"])
        .values(
            status=RunStatus.SUCCEEDED.value,
            updated_at=now,
            finished_at=now,
        )
    )
    conn.execute(
        update(agent_run_attempts)
        .where(
            agent_run_attempts.c.run_id == outbox["run_id"],
            agent_run_attempts.c.attempt == run_row["attempt_count"],
        )
        .values(status=AttemptStatus.SUCCEEDED.value, finished_at=now)
    )


def reject(conn, delivery_id, *, repairable, message, namespace, now):
    outbox = (
        conn.execute(
            select(callback_outbox).where(
                run_scope(namespace, callback_outbox.c.run_id),
                callback_outbox.c.id == delivery_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if outbox is None:
        raise DispatcherNotFound("callback delivery does not exist")
    if outbox["status"] in {"rejected", "delivered"}:
        return
    run = run_rows.run_row(conn, outbox["run_id"], namespace)
    can_repair = (
        repairable
        and run_rows.ordinary_attempt_count(conn, run["id"]) < run["max_attempts"]
    )
    conn.execute(
        update(callback_outbox)
        .where(callback_outbox.c.id == delivery_id)
        .values(
            status="rejected",
            delivered_at=now,
            last_error=message[:4000],
        )
    )
    conn.execute(
        update(agent_run_attempts)
        .where(
            agent_run_attempts.c.run_id == run["id"],
            agent_run_attempts.c.attempt == run["attempt_count"],
        )
        .values(
            status=AttemptStatus.FAILED.value,
            error_code="callback_rejected",
            error_detail=message[:8000],
            finished_at=now,
        )
    )
    conn.execute(
        update(agent_runs)
        .where(agent_runs.c.id == run["id"])
        .values(
            status=(
                RunStatus.RETRY_WAIT.value if can_repair else RunStatus.FAILED.value
            ),
            next_attempt_at=now if can_repair else None,
            submission_id=None,
            payload_sha256=None,
            result_json=None,
            error_code="callback_rejected",
            error_detail=message[:8000],
            updated_at=now,
            finished_at=None if can_repair else now,
        )
    )


def pending(conn, namespace, now, limit=100):
    rows = (
        conn.execute(
            select(callback_outbox)
            .where(
                run_scope(namespace, callback_outbox.c.run_id),
                callback_outbox.c.status == "pending",
                callback_outbox.c.next_attempt_at <= now,
            )
            .order_by(callback_outbox.c.created_at)
            .limit(limit)
        )
        .mappings()
        .all()
    )
    return [dict(row) for row in rows]


def mark_retry(conn, delivery_id, error, delay, namespace, now):
    conn.execute(
        update(callback_outbox)
        .where(
            run_scope(namespace, callback_outbox.c.run_id),
            callback_outbox.c.id == delivery_id,
            callback_outbox.c.status == "pending",
        )
        .values(
            attempts=callback_outbox.c.attempts + 1,
            next_attempt_at=now + timedelta(seconds=delay),
            last_error=error[:4000],
        )
    )


def enqueue(conn, run_row, payload, config, *, clock):
    delivery_id = payload["delivery_id"]
    serialized = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    try:
        conn.execute(
            insert(callback_outbox).values(
                id=delivery_id,
                run_id=run_row["id"],
                client_id=run_row["client_id"],
                callback_ref=callback_ref(config, run_row["client_id"]),
                payload_json=serialized,
                payload_sha256=hashlib.sha256(serialized.encode()).hexdigest(),
                status="pending",
                attempts=0,
                next_attempt_at=clock(),
                created_at=clock(),
            )
        )
    except IntegrityError:
        return


def callback_ref(config, client_id):
    client = config.clients.get(client_id)
    if client is None or not client.callbacks:
        raise DispatcherStateError("client has no registered callback")
    if len(client.callbacks) != 1:
        raise DispatcherStateError("client must register exactly one callback")
    return next(iter(client.callbacks))
