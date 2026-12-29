from __future__ import annotations

import hmac
import json
import re
import secrets
import uuid
from datetime import UTC, timedelta
from typing import Any

import jsonschema
from dispatcher_contracts import (
    TERMINAL_RUN_STATUSES,
    AgentBudget,
    AgentRunSpecV1,
    AttemptStatus,
    BudgetUsage,
    CorrelationMetadata,
    ResultCallback,
    ResultSubmission,
    Run,
    RunEvent,
    RunStatus,
    canonical_json,
    canonical_sha256,
)
from sqlalchemy import and_, insert, or_, select, update
from sqlalchemy.exc import IntegrityError, OperationalError

from agent_dispatcher.callbacks import outbox as callback_outbox_ops
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm import gateway_breaker
from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.llm.pool import LlmPool
from agent_dispatcher.persistence import (
    Database,
    agent_run_attempts,
    agent_run_events,
    agent_runs,
    approval_requests,
    utcnow,
)
from agent_dispatcher.persistence.scope import run_scope
from agent_dispatcher.runs import admission, reads
from agent_dispatcher.runs import rows as run_rows
from agent_dispatcher.runs.human_waits import HumanLoginWaits, covered_seconds
from agent_dispatcher.runs.models import ClaimedRun
from agent_dispatcher.runs.rows import (
    ACTIVE_ATTEMPT_STATUSES,
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherNotFound,
    DispatcherStateError,
)
from agent_dispatcher.runs.views import event_view

RUN_STATUSES_BLOCKING_HEARTBEAT = TERMINAL_RUN_STATUSES | {
    RunStatus.WAITING_APPROVAL.value,
    RunStatus.RESULT_PENDING_ACK.value,
}


def _delivery_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


class RunService:
    def __init__(self, database: Database, config: DispatcherConfig) -> None:
        self.database = database
        self.config = config
        self.pool = LlmPool(database, config)
        self.human_waits = HumanLoginWaits()
        self._scan_cursor = None

    def scope(self, run_id_column):
        return run_scope(self.config.namespace, run_id_column)

    def create(self, spec: AgentRunSpecV1, *, client_id: str) -> tuple[Run, bool]:
        if self.pool.redact_data(spec.model_dump(mode="json")) != spec.model_dump(
            mode="json"
        ):
            raise DispatcherStateError("RunSpec must not contain pool credentials")
        spec_hash = canonical_sha256(spec)
        try:
            existing = self.get(spec.run_id, client_id=client_id)
        except DispatcherNotFound:
            pass
        else:
            if existing.spec_sha256 != spec_hash:
                raise DispatcherConflict("run_id already exists with a different spec")
            return existing, False
        self._validate_spec(spec, client_id=client_id)
        route = self.pool.route(spec.worker_profile, spec.llm_model_id)
        if route and spec.resume_session_from:
            with self.database.connection() as conn:
                parent = conn.execute(
                    select(agent_runs.c.llm_route_json).where(
                        agent_runs.c.id == spec.resume_session_from
                    )
                ).scalar_one()
                parent_route = json.loads(parent)
                switching_model = route["model_id"] != parent_route["model_id"]
                if not switching_model:
                    route = parent_route
                used = lease_store.last_upstream(conn, spec.resume_session_from)
            if used and not switching_model:
                route["bindings"] = [
                    b for b in route["bindings"] if b["upstream_model"] == used
                ]
        origin = (
            (
                self.pool.session_origin(spec.resume_session_from)
                if spec.resume_session_from
                else spec.run_id
            )
            if route
            else None
        )
        now = utcnow()
        values = {
            "id": spec.run_id,
            "namespace": self.config.namespace,
            "client_id": client_id,
            "status": RunStatus.QUEUED.value,
            "spec_json": canonical_json(spec),
            "spec_sha256": spec_hash,
            "llm_route_json": json.dumps(route) if route else None,
            "llm_session_origin": origin,
            "llm_session_json": json.dumps(self.pool.new_session(spec.run_id))
            if origin == spec.run_id
            else None,
            "runtime_kind": spec.runtime.kind.value,
            "max_attempts": spec.execution.retry.max_attempts,
            "attempt_count": 0,
            "created_at": now,
            "updated_at": now,
        }
        try:
            with self.database.transaction() as conn:
                conn.execute(insert(agent_runs).values(**values))
        except IntegrityError:
            existing = self.get(spec.run_id, client_id=client_id)
            if existing.spec_sha256 != spec_hash:
                raise DispatcherConflict(
                    "run_id already exists with a different spec"
                ) from None
            return existing, False
        return self.get(spec.run_id), True

    def get(self, run_id: str, *, client_id: str | None = None) -> Run:
        runs = reads.get_runs(self.database, [run_id], client_id=client_id)
        if not runs:
            raise DispatcherNotFound("run does not exist")
        return runs[0]


    def spec(self, run_id: str, *, client_id: str) -> AgentRunSpecV1:
        with self.database.connection() as conn:
            row = run_rows.owned_run(conn, run_id, client_id, self.config.namespace)
        return AgentRunSpecV1.model_validate_json(row["spec_json"])

    def get_many(self, run_ids: list[str], *, client_id: str) -> list[Run]:
        return reads.get_runs(self.database, run_ids, client_id=client_id)

    def claim_next(self, worker_replica: str) -> ClaimedRun | None:
        return self._claim_pool(worker_replica)

    def _claim_pool(self, replica: str) -> ClaimedRun | None:
        now = utcnow()
        self.expire_leases(now=now)
        with self.database.connection() as conn:
            pool_ready = self.pool.ready(conn)
            query = select(agent_runs).where(
                agent_runs.c.namespace == self.config.namespace,
                agent_runs.c.status.in_(["queued", "retry_wait"]),
                or_(
                    agent_runs.c.next_attempt_at.is_(None),
                    agent_runs.c.next_attempt_at <= now,
                ),
            )
            if self._scan_cursor:
                created, run_id = self._scan_cursor
                query = query.where(
                    or_(
                        agent_runs.c.created_at > created,
                        and_(
                            agent_runs.c.created_at == created, agent_runs.c.id > run_id
                        ),
                    )
                )
            rows = (
                conn.execute(
                    query.order_by(agent_runs.c.created_at, agent_runs.c.id).limit(64)
                )
                .mappings()
                .all()
            )
        if not rows:
            self._scan_cursor = None
            return None
        for candidate in rows:
            self._scan_cursor = (candidate["created_at"], candidate["id"])
            spec = AgentRunSpecV1.model_validate_json(candidate["spec_json"])
            worker, deferred = admission.eligible_worker(self.config, spec, candidate["client_id"], pool_ready)
            if deferred is not None:
                self._wait_reason(candidate["id"], deferred)
                continue
            route = (
                json.loads(candidate["llm_route_json"])
                if candidate["llm_route_json"]
                else None
            )
            keys = self.pool.candidates(route) if route else [None]
            if route and keys:
                # A resumed session stays on its upstream model, so only those
                # Keys can ever be reserved for it (lease_store.reserve).
                with self.database.connection() as conn:
                    keys = lease_store.session_keys(conn, candidate["id"], route, keys)
            if route and not keys and self._fail_queued_quota(candidate, route):
                continue
            wait_reason = (
                "llm_capacity_wait" if keys else "llm_configuration_unavailable"
            )
            if route and not keys and self.pool.candidates(route, include_paused=True):
                wait_reason = "llm_gateway_paused"
            for key_id in keys:
                for retry in range(3):
                    try:
                        with self.pool.lock, self.database.transaction() as conn:
                            if self.pool.registry.admission_paused:
                                break
                            claimed, deferred = admission.reserve_attempt(conn, self.config, self.pool, spec, candidate, route, key_id, replica, now)
                            if claimed is None:
                                if deferred is not None:
                                    wait_reason = deferred
                                break
                        return claimed
                    except OperationalError as exc:
                        code = getattr(exc.orig, "args", [None])[0]
                        if (
                            code not in {1205, 1213}
                            and "locked" not in str(exc.orig).lower()
                        ):
                            raise
                        if retry == 2:
                            break
            self._wait_reason(
                candidate["id"],
                wait_reason,
            )
        return None

    def _wait_reason(self, run_id: str, reason: str) -> None:
        with self.database.transaction() as conn:
            row = run_rows.run_row(conn, run_id, self.config.namespace)
            if (
                row["status"] not in {"queued", "retry_wait"}
                or row["llm_wait_reason"] == reason
            ):
                return
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == run_id)
                .values(llm_wait_reason=reason)
            )
            run_rows.append_system_event(conn, run_id, row["attempt_count"], kind="phase", content=json.dumps({"phase": reason}), recorded_at=utcnow())

    def heartbeat(
        self,
        run_id: str,
        attempt: int,
        token: str,
        *,
        status: AttemptStatus | None = None,
    ) -> Run:
        now = utcnow()
        with self.database.transaction() as conn:
            run_rows.run_row(conn, run_id, self.config.namespace)
            row = run_rows.require_active_attempt(conn, run_id, attempt, token, now, self.config.namespace)
            spec = run_rows.run_spec(conn, run_id, self.config.namespace)
            run_row = run_rows.run_row(conn, run_id, self.config.namespace)
            lease = now + timedelta(seconds=spec.execution.lease_seconds)
            if run_row["llm_route_json"]:
                lease_store.renew(conn, run_id, attempt, lease)
            values: dict[str, Any] = {"lease_expires_at": lease}
            run_values: dict[str, Any] = {"updated_at": now}
            if status is not None:
                if status.value not in ACTIVE_ATTEMPT_STATUSES:
                    raise DispatcherStateError("heartbeat status is not active")
                values["status"] = status.value
                if status is AttemptStatus.RUNNING and row["started_at"] is None:
                    values["started_at"] = now
                if run_row["status"] not in RUN_STATUSES_BLOCKING_HEARTBEAT:
                    run_values["status"] = self._run_status_for_attempt(status).value
            conn.execute(
                update(agent_run_attempts)
                .where(agent_run_attempts.c.id == row["id"])
                .values(**values)
            )
            conn.execute(
                update(agent_runs).where(agent_runs.c.id == run_id).values(**run_values)
            )
        return self.get(run_id)

    def remember_environment(self, claimed: ClaimedRun, *, environment_id: str) -> None:
        """Publish provisioning output even when cancellation beat runtime.ensure.

        This never renews a lease or reactivates the attempt; it only preserves the
        cleanup handle so the business owner can reclaim a stopped environment.
        """
        with self.database.transaction() as conn:
            run_rows.run_row(conn, claimed.run_id, self.config.namespace)
            conn.execute(
                update(agent_run_attempts)
                .where(
                    agent_run_attempts.c.run_id == claimed.run_id,
                    agent_run_attempts.c.attempt == claimed.attempt,
                    agent_run_attempts.c.token_hash == run_rows.hash_token(claimed.token),
                )
                .values(environment_id=environment_id)
            )

    def bind_attempt(
        self,
        claimed: ClaimedRun,
        *,
        environment_id: str,
        session_id: str | None = None,
    ) -> None:
        now = utcnow()
        with self.database.transaction() as conn:
            row = run_rows.require_active_attempt(conn, claimed.run_id, claimed.attempt, claimed.token, now, self.config.namespace)
            conn.execute(
                update(agent_run_attempts)
                .where(agent_run_attempts.c.id == row["id"])
                .values(
                    environment_id=environment_id,
                    session_id=session_id
                    if session_id is not None
                    else row["session_id"],
                )
            )

    def append_events(self, run_id: str, attempt: int, token: str, events: list[RunEvent]) -> None:
        if not events:
            return
        now = utcnow()
        with self.database.transaction() as conn:
            run_rows.require_active_attempt(conn, run_id, attempt, token, now, self.config.namespace)
            run_rows.append_events(conn, run_id, attempt, events, redact_data=self.pool.redact_data)

    def enqueue_control(
        self,
        run_id: str,
        client_id: str,
        kind: str,
        message: str,
        *,
        expected_attempt: int | None = None,
    ) -> dict:
        if kind not in {"steer", "stop", "checkpoint"}:
            raise DispatcherStateError("unknown control kind")
        now = utcnow()
        with self.database.transaction() as conn:
            run = run_rows.owned_run(conn, run_id, client_id, self.config.namespace)
            row = run_rows.worker_attempt(conn, run, run["attempt_count"], now)
            if expected_attempt is not None and row["attempt"] != expected_attempt:
                raise DispatcherConflict("control targets a stale attempt")
            spec = AgentRunSpecV1.model_validate_json(run["spec_json"])
            if (
                kind != "steer"
                and spec.execution.agent_budget is None
                and not spec.execution.settlement
            ):
                raise DispatcherStateError(
                    "stop/checkpoint requires Agent budget support"
                )
            previous = json.loads(row["control_json"]) if row["control_json"] else None
            if previous and previous.get("state") != "applied":
                raise DispatcherConflict("a control is already pending")
            payload = {
                "id": secrets.token_hex(8),
                "kind": kind,
                "message": message[:4000],
                "attempt": row["attempt"],
                "created_at": now.isoformat(),
            }
            conn.execute(
                update(agent_run_attempts)
                .where(agent_run_attempts.c.id == row["id"])
                .values(control_json=json.dumps(payload, ensure_ascii=False))
            )
            return payload

    def poll_control(self, run_id: str, attempt: int, capability: str) -> dict | None:
        with self.database.transaction() as conn:
            _, row = run_rows.authorize_worker_tool(conn, run_id, attempt, capability, self.config.namespace, utcnow())
            payload = json.loads(row["control_json"]) if row["control_json"] else None
            return payload if payload and payload.get("state") != "applied" else None

    def ack_control(
        self, run_id: str, attempt: int, capability: str, control_id: str
    ) -> None:
        # Authorization and acknowledgement share the Run lock: cancellation or
        # attempt replacement cannot race between the check and the update.
        with self.database.transaction() as conn:
            _, row = run_rows.authorize_worker_tool(conn, run_id, attempt, capability, self.config.namespace, utcnow())
            payload = json.loads(row["control_json"]) if row["control_json"] else None
            if not payload or payload["id"] != control_id:
                raise DispatcherConflict("control identity is no longer current")
            if payload.get("state") == "applied":
                return
            payload["state"] = "applied"
            conn.execute(
                update(agent_run_attempts)
                .where(agent_run_attempts.c.id == row["id"])
                .values(control_json=json.dumps(payload, ensure_ascii=False))
            )


    def authorize_worker_tool(self, run_id: str, attempt: int, capability: str):
        with self.database.transaction() as conn:
            run, _ = run_rows.authorize_worker_tool(conn, run_id, attempt, capability, self.config.namespace, utcnow())
            return run["client_id"], AgentRunSpecV1.model_validate_json(
                run["spec_json"]
            )

    def record_budget(self, claimed: ClaimedRun, usage: BudgetUsage) -> None:
        # Limits come from the frozen Run, not from model/tool output.
        if (
            usage.limits != (claimed.spec.execution.agent_budget or AgentBudget())
            or usage.settlement != claimed.spec.execution.settlement
        ):
            raise DispatcherStateError("budget identity does not match RunSpec")
        with self.database.transaction() as conn:
            row = run_rows.require_active_attempt(conn, claimed.run_id, claimed.attempt, claimed.token, utcnow(), self.config.namespace)
            previous = (
                BudgetUsage.model_validate_json(row["budget_json"])
                if row["budget_json"]
                else None
            )
            if previous and (
                usage.turns_completed < previous.turns_completed
                or usage.elapsed_seconds < previous.elapsed_seconds
            ):
                if not usage.yield_reason:
                    return
                usage = usage.model_copy(
                    update={
                        "turns_completed": previous.turns_completed,
                        "elapsed_seconds": max(
                            usage.elapsed_seconds, previous.elapsed_seconds
                        ),
                    }
                )
            conn.execute(
                update(agent_run_attempts)
                .where(agent_run_attempts.c.id == row["id"])
                .values(budget_json=usage.model_dump_json())
            )

    def yield_attempt(self, claimed: ClaimedRun, usage: BudgetUsage) -> Run:
        if usage.yield_reason is None:
            raise DispatcherStateError("yield requires an explicit cause")
        self.record_budget(claimed, usage)
        now = utcnow()
        with self.database.transaction() as conn:
            row = run_rows.require_active_attempt(conn, claimed.run_id, claimed.attempt, claimed.token, now, self.config.namespace)
            conn.execute(
                update(agent_run_attempts)
                .where(agent_run_attempts.c.id == row["id"])
                .values(status=AttemptStatus.YIELDED.value, finished_at=now)
            )
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == claimed.run_id)
                .values(
                    status=RunStatus.YIELDED.value,
                    next_attempt_at=None,
                    finished_at=now,
                    updated_at=now,
                )
            )
            run_rows.cancel_pending_approvals(conn, claimed.run_id, claimed.attempt, now)
        return self.get(claimed.run_id)

    def append_system_event(self, run_id: str, attempt: int, *, kind: str, content: str, tool_name: str | None = None, is_error: bool = False) -> None:
        now = utcnow()
        with self.database.transaction() as conn:
            run_rows.run_row(conn, run_id, self.config.namespace)
            run_rows.append_system_event(conn, run_id, attempt, kind=kind, content=self.pool.redact(content)[:32_000], tool_name=tool_name, is_error=is_error, recorded_at=now)

    def record_result(
        self,
        run_id: str,
        attempt: int,
        token: str,
        submission_id: str,
        result: ResultSubmission,
    ) -> Run:
        now = utcnow()
        if self.pool.redact_data(result.model_dump(mode="json")) != result.model_dump(
            mode="json"
        ):
            raise DispatcherStateError("result must not contain pool credentials")
        payload_hash = canonical_sha256(result)
        already_recorded = False
        with self.database.transaction() as conn:
            run_row = run_rows.run_row(conn, run_id, self.config.namespace)
            if run_row["status"] in {
                RunStatus.RESULT_PENDING_ACK.value,
                RunStatus.SUCCEEDED.value,
            }:
                if run_row["submission_id"] == submission_id and hmac.compare_digest(
                    run_row["payload_sha256"], payload_hash
                ):
                    already_recorded = True
                else:
                    raise DispatcherConflict("run already has a different result")
            if already_recorded:
                attempt_row = None
            else:
                attempt_row = run_rows.require_active_attempt(conn, run_id, attempt, token, now, self.config.namespace)
            if already_recorded:
                callback = None
            else:
                spec = AgentRunSpecV1.model_validate_json(run_row["spec_json"])
                tools = {item.name: item for item in spec.result_tools}
                tool = tools.get(result.tool_name)
                if tool is None:
                    raise DispatcherStateError("result tool is not allowed by this run")
                try:
                    jsonschema.validate(result.arguments, tool.input_schema)
                except jsonschema.ValidationError as exc:
                    raise DispatcherStateError(
                        f"result schema rejected: {exc.message}"
                    ) from exc
                callback = ResultCallback(
                    delivery_id=_delivery_id("result"),
                    run_id=run_id,
                    correlation=self._correlation(run_row),
                    attempt=attempt,
                    submission_id=submission_id,
                    payload_sha256=payload_hash,
                    result=result,
                )
                conn.execute(
                    update(agent_runs)
                    .where(agent_runs.c.id == run_id)
                    .values(
                        status=RunStatus.RESULT_PENDING_ACK.value,
                        submission_id=submission_id,
                        payload_sha256=payload_hash,
                        result_json=canonical_json(result),
                        updated_at=now,
                    )
                )
                assert attempt_row is not None
                callback_outbox_ops.enqueue(conn, run_row, callback.model_dump(mode="json"), self.config, clock=utcnow)
        return self.get(run_id)

    def mark_callback_delivered(self, delivery_id: str) -> None:
        now = utcnow()
        with self.database.transaction() as conn:
            callback_outbox_ops.mark_delivered(conn, delivery_id, self.config.namespace, now)

    def reject_callback(self, delivery_id: str, *, repairable: bool, message: str) -> None:
        now = utcnow()
        with self.database.transaction() as conn:
            callback_outbox_ops.reject(conn, delivery_id, repairable=repairable, message=message, namespace=self.config.namespace, now=now)


    def _fail_queued_quota(self, candidate, route):
        from agent_dispatcher.llm.binding_faults import blocked_bindings

        with self.pool.lock, self.database.transaction() as conn:
            row = run_rows.run_row(conn, candidate["id"], self.config.namespace)
            if row["status"] not in {"queued", "retry_wait"}:
                return False
            configured = lease_store.session_keys(
                conn,
                row["id"],
                route,
                self.pool.candidates(route, conn=conn, include_blocked=True),
            )
            blocked = blocked_bindings(conn)
            if not configured or any(
                (k, route["model_id"]) not in blocked for k in configured
            ):
                return False
            fault = blocked[configured[0], route["model_id"]]
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == row["id"])
                .values(
                    status="failed",
                    error_code="model_quota_exhausted",
                    error_detail=fault["fault_json"],
                    next_attempt_at=None,
                    llm_wait_reason=None,
                    finished_at=utcnow(),
                    updated_at=utcnow(),
                )
            )
            return True

    def fail_attempt(
        self,
        claimed: ClaimedRun,
        *,
        error_code: str,
        detail: str,
        retryable: bool = True,
    ) -> Run:
        now = utcnow()
        detail = self.pool.redact(detail)
        with self.pool.lock, self.database.transaction() as conn:
            run_row = run_rows.run_row(conn, claimed.run_id, self.config.namespace)
            row = run_rows.require_active_attempt(conn, claimed.run_id, claimed.attempt, claimed.token, now, self.config.namespace)
            can_retry = (
                retryable
                and run_rows.ordinary_attempt_count(conn, claimed.run_id)
                < run_row["max_attempts"]
            )
            if error_code == "model_quota_exhausted" and claimed.llm_key_id:
                from dispatcher_contracts.model_faults import ModelFault

                from agent_dispatcher.llm.binding_faults import record_quota_fault

                record_quota_fault(
                    conn, claimed, ModelFault.model_validate_json(detail)
                )
                # Each rejected binding is excluded; quota retries do not burn
                # the ordinary worker failure allowance. No automatic unblock.
                can_retry = retryable and bool(
                    lease_store.session_keys(
                        conn,
                        claimed.run_id,
                        claimed.llm_route,
                        self.pool.candidates(claimed.llm_route, conn=conn),
                    )
                )
            if error_code == gateway_breaker.TRANSIENT_CODE and claimed.llm_key_id:
                from dispatcher_contracts.model_faults import ModelFault

                try:
                    fault = ModelFault.model_validate_json(detail)
                except ValueError:
                    fault = None
                if fault is not None and self.pool.breakers.observe_failure(
                    conn, claimed, fault, now
                ):
                    # The gateway, not this request, is failing: wait for its recovery
                    # probe instead of spending the Run's own attempts.
                    error_code = gateway_breaker.UNAVAILABLE_CODE
                    can_retry = retryable
            run_status = RunStatus.RETRY_WAIT if can_retry else RunStatus.FAILED
            next_attempt = (
                now
                + timedelta(seconds=claimed.spec.execution.retry.retry_backoff_seconds)
                if can_retry
                else None
            )
            conn.execute(
                update(agent_run_attempts)
                .where(agent_run_attempts.c.id == row["id"])
                .values(
                    status=AttemptStatus.FAILED.value,
                    error_code=error_code,
                    error_detail=detail[:8000],
                    finished_at=now,
                )
            )
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == claimed.run_id)
                .values(
                    status=run_status.value,
                    next_attempt_at=next_attempt,
                    error_code=error_code,
                    error_detail=detail[:8000],
                    updated_at=now,
                    finished_at=None if can_retry else now,
                )
            )
            run_rows.cancel_pending_approvals(conn, claimed.run_id, claimed.attempt, now)
        return self.get(claimed.run_id)

    def cancel(
        self,
        run_id: str,
        client_id: str,
        reason: str,
        environment_action: str = "stop",
        spec: AgentRunSpecV1 | None = None,
        expected_attempt: int | None = None,
    ) -> Run:
        now = utcnow()
        reason = self.pool.redact(reason)
        strength = {"retain": 0, "stop": 1, "destroy": 2}
        if environment_action not in strength:
            raise DispatcherStateError("invalid cancellation environment action")
        # CancelRunRequest already enforces a strict positive attempt.
        if expected_attempt is not None and spec is not None:
            raise DispatcherStateError("attempt-scoped cancellation requires an existing Run")
        if spec is not None:
            if client_id not in self.config.clients:
                raise DispatcherAuthError("unknown client")
            if spec.run_id != run_id:
                raise DispatcherConflict("cancellation spec does not match run_id")
            if spec.execution.browser_access is not None:
                environment_action = "retain"
            payload = spec.model_dump(mode="json")
            if self.pool.redact_data(payload) != payload:
                raise DispatcherStateError("RunSpec must not contain pool credentials")
            # A terminal row fences delayed creates without making the old spec
            # executable. The unique run ID serializes this with concurrent create.
            try:
                with self.database.transaction() as conn:
                    conn.execute(
                        insert(agent_runs).values(
                            id=run_id,
                            namespace=self.config.namespace,
                            client_id=client_id,
                            status=RunStatus.CANCELLED.value,
                            spec_json=canonical_json(spec),
                            spec_sha256=canonical_sha256(spec),
                            runtime_kind=spec.runtime.kind.value,
                            max_attempts=spec.execution.retry.max_attempts,
                            attempt_count=0,
                            cancel_reason=reason,
                            cancel_action=environment_action,
                            created_at=now,
                            updated_at=now,
                            finished_at=now,
                        )
                    )
            except IntegrityError:
                # Only an existing ID is a race winner. Other constraints are errors.
                with self.database.connection() as conn:
                    if not conn.execute(
                        select(agent_runs.c.id).where(agent_runs.c.id == run_id)
                    ).first():
                        raise
                # Ownership, namespace and hash are checked under lock below.
        with self.database.transaction() as conn:
            row = run_rows.owned_run(conn, run_id, client_id, self.config.namespace)
            if expected_attempt is not None and row["attempt_count"] != expected_attempt:
                raise DispatcherConflict("cancellation attempt is stale")
            if spec is not None and row["spec_sha256"] != canonical_sha256(spec):
                raise DispatcherConflict("run_id already exists with a different spec")
            if row["status"] == RunStatus.SUCCEEDED.value:
                raise DispatcherConflict("succeeded run cannot be cancelled")
            shared_browser_policy = AgentRunSpecV1.model_validate_json(row["spec_json"]).execution.browser_access is not None
            if shared_browser_policy:
                environment_action = "retain"
            already_cancelled = row["status"] == RunStatus.CANCELLED.value
            if already_cancelled and (
                (shared_browser_policy and row["cancel_action"] != "retain")
                or strength[environment_action] > strength.get(row["cancel_action"], 0)
            ):
                # Pause followed by Delete must upgrade a still-provisioning attempt
                # to destroy; weaker replays must never downgrade reclamation.
                conn.execute(
                    update(agent_runs)
                    .where(agent_runs.c.id == run_id)
                    .values(
                        cancel_action=environment_action,
                        updated_at=now,
                    )
                )
            if not already_cancelled:
                conn.execute(
                    update(agent_runs)
                    .where(agent_runs.c.id == run_id)
                    .values(
                        status=RunStatus.CANCELLED.value,
                        cancel_reason=reason,
                        cancel_action=environment_action,
                        updated_at=now,
                        finished_at=now,
                    )
                )
                conn.execute(
                    update(agent_run_attempts)
                    .where(
                        agent_run_attempts.c.run_id == run_id,
                        agent_run_attempts.c.status.in_(ACTIVE_ATTEMPT_STATUSES),
                    )
                    .values(status=AttemptStatus.CANCELLED.value, finished_at=now)
                )
                run_rows.cancel_pending_approvals(conn, run_id, None, now)
        return self.get(run_id)

    def cancellation_action(self, run_id: str) -> str | None:
        with self.database.connection() as conn:
            row = run_rows.run_row(conn, run_id, self.config.namespace)
        return (
            row["cancel_action"] if row["status"] == RunStatus.CANCELLED.value else None
        )

    def _approval_wait_intervals(self, run_id: str, attempt: int):
        now = utcnow()
        with self.database.connection() as conn:
            rows = conn.execute(
                select(approval_requests).where(
                    self.scope(approval_requests.c.run_id),
                    approval_requests.c.run_id == run_id,
                    approval_requests.c.attempt == attempt,
                ).order_by(approval_requests.c.created_at)
            ).mappings().all()
        intervals = []
        for row in rows:
            if row["status"] == "consumed":
                end = row["consumed_at"] or row["created_at"]
            elif row["status"] in {"pending", "approved"}:
                end = now
            else:
                end = row["decided_at"] or row["created_at"]
            end = min(end, now, row["expires_at"])
            intervals.append((
                row["created_at"].replace(tzinfo=UTC).timestamp(),
                end.replace(tzinfo=UTC).timestamp(),
            ))
        return intervals

    def execution_wait_seconds(self, run_id: str, attempt: int) -> float:
        """Exclude only server-authorized waits, never worker-reported wall time."""
        return covered_seconds([
            *self._approval_wait_intervals(run_id, attempt),
            *self.human_waits.intervals(run_id, attempt),
        ])

    def events(
        self, run_id: str, client_id: str, since: int = 0, limit: int = 2000
    ) -> list[dict[str, Any]]:
        with self.database.connection() as conn:
            run_rows.owned_run(conn, run_id, client_id, self.config.namespace, any_namespace=True)
            rows = (
                conn.execute(
                    select(agent_run_events)
                    .where(
                        agent_run_events.c.run_id == run_id,
                        agent_run_events.c.id > since,
                    )
                    .order_by(agent_run_events.c.id)
                    .limit(limit)
                )
                .mappings()
                .all()
            )
        return [event_view(row) for row in rows]

    def pending_callbacks(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.database.connection() as conn:
            return callback_outbox_ops.pending(conn, self.config.namespace, utcnow(), limit)

    def mark_callback_retry(self, delivery_id: str, error: str, delay: int) -> None:
        now = utcnow()
        with self.database.transaction() as conn:
            callback_outbox_ops.mark_retry(conn, delivery_id, error, delay, self.config.namespace, now)

    def expire_leases(self, *, now=None) -> int:
        now = now or utcnow()
        expired = 0
        with self.database.connection() as conn:
            rows = (
                conn.execute(
                    select(agent_run_attempts)
                    .where(
                        self.scope(agent_run_attempts.c.run_id),
                        agent_run_attempts.c.status.in_(ACTIVE_ATTEMPT_STATUSES),
                        agent_run_attempts.c.lease_expires_at <= now,
                    )
                    .order_by(agent_run_attempts.c.lease_expires_at)
                    .limit(256)
                )
                .mappings()
                .all()
            )
        for candidate in rows:
            with self.database.transaction() as conn:
                run = run_rows.run_row(conn, candidate["run_id"], self.config.namespace)
                row = (
                    conn.execute(
                        select(agent_run_attempts).where(
                            agent_run_attempts.c.id == candidate["id"]
                        )
                    )
                    .mappings()
                    .one()
                )
                if (
                    row["status"] not in ACTIVE_ATTEMPT_STATUSES
                    or row["lease_expires_at"] > now
                ):
                    continue
                if run["llm_route_json"] and self.pool.unreleased(conn, row["run_id"]):
                    continue
                if run["status"] in {
                    *TERMINAL_RUN_STATUSES,
                    RunStatus.RESULT_PENDING_ACK.value,
                }:
                    continue
                can_retry = (
                    run_rows.ordinary_attempt_count(conn, run["id"]) < run["max_attempts"]
                )
                conn.execute(
                    update(agent_run_attempts)
                    .where(agent_run_attempts.c.id == row["id"])
                    .values(status=AttemptStatus.EXPIRED.value, finished_at=now)
                )
                conn.execute(
                    update(agent_runs)
                    .where(agent_runs.c.id == row["run_id"])
                    .values(
                        status=(
                            RunStatus.QUEUED.value
                            if can_retry
                            else RunStatus.FAILED.value
                        ),
                        error_code="lease_expired",
                        error_detail="worker attempt lease expired",
                        updated_at=now,
                        finished_at=None if can_retry else now,
                    )
                )
                run_rows.cancel_pending_approvals(conn, row["run_id"], row["attempt"], now)
                expired += 1
        return expired

    def last_session(self, run_id: str, *, client_id: str) -> tuple[int, str] | None:
        return reads.last_session(self.database, self.config.namespace, run_id, client_id=client_id)


    @staticmethod
    def _correlation(run_row) -> CorrelationMetadata:
        spec = AgentRunSpecV1.model_validate_json(run_row["spec_json"])
        return spec.correlation

    def _validate_spec(self, spec: AgentRunSpecV1, *, client_id: str) -> None:
        client = self.config.clients.get(client_id)
        if client is None:
            raise DispatcherAuthError("unknown client")
        callback_outbox_ops.callback_ref(self.config, client_id)
        admission.validate_client_profiles(self.config, spec, client_id)
        admission.validate_execution_profiles(self.config, spec)
        if spec.correlation.task_kind == "report":
            labels = spec.correlation.labels
            if (spec.execution.browser_access != "none"
                    or spec.resume_session_from is not None
                    or not labels.get("report_environment_id")
                    or not re.fullmatch(r"[a-f0-9]{64}", labels.get("report_external_id", ""))):
                raise DispatcherStateError("report requires a pinned Docker workspace and a fresh read-only Pi session")
        if spec.resume_session_from:
            admission.validate_resume(self.database, self.config, self.pool, spec, client_id=client_id)


    @staticmethod
    def _run_status_for_attempt(status: AttemptStatus) -> RunStatus:
        return {
            AttemptStatus.LEASED: RunStatus.PROVISIONING,
            AttemptStatus.PROVISIONING: RunStatus.PROVISIONING,
            AttemptStatus.RUNNING: RunStatus.RUNNING,
        }[status]
