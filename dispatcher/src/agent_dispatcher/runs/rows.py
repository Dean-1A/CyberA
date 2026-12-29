"""Run/attempt access within caller-owned transactions and explicit lock scopes."""

import hashlib
import hmac
import json

from dispatcher_contracts import (
    TERMINAL_RUN_STATUSES,
    AgentRunSpecV1,
    ApprovalStatus,
    AttemptStatus,
    RunEvent,
    RunStatus,
)
from sqlalchemy import func, insert, select, update

from agent_dispatcher.persistence import (
    agent_run_attempts,
    agent_run_events,
    agent_runs,
    approval_requests,
)

ACTIVE_ATTEMPT_STATUSES = {
    AttemptStatus.LEASED.value,
    AttemptStatus.PROVISIONING.value,
    AttemptStatus.RUNNING.value,
}


class DispatcherConflict(RuntimeError):
    pass


class DispatcherNotFound(LookupError):
    pass


class DispatcherStateError(RuntimeError):
    pass


class DispatcherAuthError(RuntimeError):
    pass


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def cancel_pending_approvals(conn, run_id: str, attempt: int | None, now) -> None:
    """Pending approvals end with their attempt, or with the Run when attempt is None."""
    conditions = [
        approval_requests.c.run_id == run_id,
        approval_requests.c.status == ApprovalStatus.PENDING.value,
    ]
    if attempt is not None:
        conditions.append(approval_requests.c.attempt == attempt)
    conn.execute(
        update(approval_requests)
        .where(*conditions)
        .values(status=ApprovalStatus.CANCELLED.value, decided_at=now)
    )


def run_row(conn, run_id: str, namespace: str, *, any_namespace=False, lock=True):
    conditions = [agent_runs.c.id == run_id]
    if not any_namespace:
        # Client read views may span namespaces sharing this database;
        # execution and control paths stay namespace-scoped.
        conditions.append(agent_runs.c.namespace == namespace)
    query = select(agent_runs).where(*conditions)
    if lock:
        query = query.with_for_update()
    row = conn.execute(query).mappings().one_or_none()
    if row is None:
        raise DispatcherNotFound("run does not exist")
    return row


def owned_run(
    conn, run_id: str, client_id: str, namespace: str, *, any_namespace=False
):
    """Another client's Run is reported as missing, never as forbidden."""
    row = run_row(conn, run_id, namespace, any_namespace=any_namespace)
    if row["client_id"] != client_id:
        raise DispatcherNotFound("run does not exist")
    return row


def worker_attempt(conn, run, attempt, now):
    row = find_attempt(conn, run["id"], attempt)
    if (
        not row
        or not row["tool_token_hash"]
        or run["attempt_count"] != attempt
        or run["status"] in TERMINAL_RUN_STATUSES
        or run["status"] == RunStatus.RESULT_PENDING_ACK.value
        or row["status"] not in ACTIVE_ATTEMPT_STATUSES
        or row["lease_expires_at"] <= now
    ):
        raise DispatcherConflict("attempt capability is expired or revoked")
    return row


def require_active_attempt(
    conn, run_id: str, attempt: int, token: str, now, namespace: str
):
    run_row(conn, run_id, namespace)
    row = find_attempt(conn, run_id, attempt)
    if row is None:
        raise DispatcherNotFound("attempt does not exist")
    if not hmac.compare_digest(row["token_hash"], hash_token(token)):
        raise DispatcherAuthError("attempt token is invalid")
    if row["status"] not in ACTIVE_ATTEMPT_STATUSES:
        raise DispatcherStateError("attempt is no longer active")
    if row["lease_expires_at"] <= now:
        raise DispatcherStateError("attempt lease has expired")
    return row


def authorize_worker_tool(conn, run_id, attempt, capability, namespace, now):
    run = run_row(conn, run_id, namespace)
    row = worker_attempt(conn, run, attempt, now)
    if not hmac.compare_digest(row["tool_token_hash"], hash_token(capability)):
        raise DispatcherAuthError("invalid attempt capability")
    return run, row


def run_spec(conn, run_id: str, namespace: str) -> AgentRunSpecV1:
    return AgentRunSpecV1.model_validate_json(
        run_row(conn, run_id, namespace)["spec_json"]
    )


def browser_unreleased(conn, run_id):
    states = conn.execute(
        select(agent_run_attempts.c.browser_json).where(
            agent_run_attempts.c.run_id == run_id,
            agent_run_attempts.c.browser_json.is_not(None),
        )
    ).scalars()
    return any(json.loads(state).get("released") is not True for state in states)


def find_attempt(conn, run_id, attempt):
    return (
        conn.execute(
            select(agent_run_attempts).where(
                agent_run_attempts.c.run_id == run_id,
                agent_run_attempts.c.attempt == attempt,
            )
        )
        .mappings()
        .one_or_none()
    )


def attempt_row(conn, run_id, attempt):
    row = find_attempt(conn, run_id, attempt)
    if row is None:
        raise DispatcherNotFound("attempt does not exist")
    return row


def lock_run_id(conn, run_id, namespace):
    return (
        conn.execute(
            select(agent_runs.c.id)
            .where(
                agent_runs.c.namespace == namespace,
                agent_runs.c.id == run_id,
            )
            .with_for_update()
        ).first()
        is not None
    )


def session_origin(conn, run_id, namespace):
    return conn.execute(
        select(agent_runs.c.llm_session_origin).where(
            agent_runs.c.namespace == namespace,
            agent_runs.c.id == run_id,
        )
    ).scalar_one()


def next_event_sequence(conn, run_id, attempt):
    # Caller holds the Run row lock across sequence allocation and event writes.
    maximum = conn.execute(
        select(func.max(agent_run_events.c.seq)).where(
            agent_run_events.c.run_id == run_id,
            agent_run_events.c.attempt == attempt,
        )
    ).scalar_one()
    return int(maximum) + 1 if maximum is not None else 0


def append_system_event(
    conn, run_id, attempt, *, kind, content, recorded_at, tool_name=None, is_error=False
):
    seq = next_event_sequence(conn, run_id, attempt)
    conn.execute(
        insert(agent_run_events).values(
            run_id=run_id,
            attempt=attempt,
            seq=seq,
            kind=kind,
            content=content,
            tool_name=tool_name,
            is_error=int(is_error),
            recorded_at=recorded_at,
        )
    )


def append_events(conn, run_id, attempt, events, *, redact_data):
    next_seq = next_event_sequence(conn, run_id, attempt)
    for offset, event in enumerate(events):
        event = RunEvent.model_validate(redact_data(event.model_dump(mode="json")))
        stored = event.model_copy(update={"seq": next_seq + offset})
        usage = stored.usage
        conn.execute(
            insert(agent_run_events).values(
                run_id=run_id,
                attempt=attempt,
                seq=stored.seq,
                kind=stored.kind,
                # redact_data above already covered every string field.
                content=stored.content,
                tool_name=stored.tool_name,
                model=stored.model,
                agent_id=stored.agent_id,
                parent_id=stored.parent_id,
                call_id=stored.call_id,
                turn_index=stored.turn_index,
                input_tokens=usage.input_tokens if usage else None,
                output_tokens=usage.output_tokens if usage else None,
                cache_read_tokens=usage.cache_read_tokens if usage else None,
                cache_write_tokens=usage.cache_write_tokens if usage else None,
                is_error=int(stored.is_error),
                recorded_at=stored.recorded_at.replace(tzinfo=None),
            )
        )


def ordinary_attempt_count(conn, run_id):
    """Attempts that count against ``max_attempts``: not quota or gateway-pause waits."""
    return conn.execute(
        select(func.count())
        .select_from(agent_run_attempts)
        .where(
            agent_run_attempts.c.run_id == run_id,
            (agent_run_attempts.c.error_code.is_(None))
            | agent_run_attempts.c.error_code.not_in(
                ("model_quota_exhausted", "model_gateway_unavailable")
            ),
        )
    ).scalar_one()
