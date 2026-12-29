from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta

from dispatcher_contracts import (
    AgentRunSpecV1,
    Approval,
    ApprovalClassification,
    ApprovalDecisionRequest,
    ApprovalStatus,
    CreateApprovalRequest,
    RunStatus,
)
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from agent_dispatcher.approvals.classifier import EgressClassifier
from agent_dispatcher.approvals.context import recent_context
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.persistence import (
    Database,
    agent_run_attempts,
    agent_runs,
    approval_requests,
    utcnow,
)
from agent_dispatcher.runs import rows as run_rows
from agent_dispatcher.runs.rows import (
    ACTIVE_ATTEMPT_STATUSES,
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherNotFound,
    DispatcherStateError,
)
from agent_dispatcher.runs.service import RunService


class ApprovalService:
    def __init__(
        self,
        database: Database,
        config: DispatcherConfig,
        runs: RunService,
    ) -> None:
        self.database = database
        self.config = config
        self.runs = runs

    def classify(
        self,
        capability: str,
        tool: str,
        command: str,
        classifier: EgressClassifier,
    ) -> ApprovalClassification:
        run, attempt, _ = self._authorize_capability(capability)
        self._reject_pool_credentials({"tool": tool, "command": command})
        model_ids = self._approval_models(run)
        context = (
            self._analysis_context(run, attempt)
            if classifier.configured(model_ids)
            else None
        )
        return classifier.classify(
            tool,
            command,
            context=context,
            client_id=run["client_id"],
            model_ids=model_ids,
        )

    @staticmethod
    def _approval_models(run) -> list[str]:
        return AgentRunSpecV1.model_validate_json(run["spec_json"]).approval_model_ids

    def _analysis_context(self, run, attempt):
        return recent_context(
            self.database, self.config.namespace, run, attempt["attempt"], self.runs.pool.redact,
        )

    def request(
        self,
        capability: str,
        body: CreateApprovalRequest,
        classifier: EgressClassifier | None = None,
    ) -> Approval:
        audit_reason = body.audit_reason
        # Authorize and reject protected credentials before sending anything to AI.
        # Model I/O stays outside SQL transactions; authorization is checked again below.
        run = attempt = None
        if classifier is not None:
            run, attempt, _ = self._authorize_capability(capability)
        model_ids = self._approval_models(run) if run is not None else []
        if classifier is not None and classifier.configured(model_ids):
            self._reject_pool_credentials(body.model_dump(mode="json"))
            context = self._analysis_context(run, attempt)
            analysis = classifier.classify(
                body.tool,
                body.command,
                context=context,
                client_id=run["client_id"],
                model_ids=model_ids,
            )
            coverage = (
                f"参考最近 {len(context['events'])} 条执行记录、"
                f"{len(context.get('recent_approvals', []))} 条历史审批"
            )
            if context["truncated"]:
                coverage += "（上下文已截断）"
            audit_reason = (
                f"AI 审批分析 · {coverage}：\n{analysis.reason[:760]}"
            )
        now = utcnow()
        self.expire(now=now)
        with self.database.transaction() as conn:
            run, attempt, profile_name = self._authorize_capability(
                capability, conn=conn, now=now
            )
            self._reject_pool_credentials(body.model_dump(mode="json"))
            profile = self.config.approval_profiles[profile_name]
            fingerprint = self._fingerprint(body.tool, body.command)
            existing = conn.execute(
                select(approval_requests)
                .where(
                    approval_requests.c.run_id == run["id"],
                    approval_requests.c.attempt == attempt["attempt"],
                    approval_requests.c.fingerprint == fingerprint,
                    approval_requests.c.status.in_(
                        [ApprovalStatus.PENDING.value, ApprovalStatus.DENIED.value]
                    ),
                )
                .order_by(approval_requests.c.created_at.desc())
                .limit(1)
            ).mappings().one_or_none()
            if existing is not None:
                return self._model(existing)
            approval_id = f"approval_{uuid.uuid4().hex}"
            values = {
                "id": approval_id,
                "run_id": run["id"],
                "attempt": attempt["attempt"],
                "tool": body.tool,
                "tool_call_id": body.tool_call_id,
                "fingerprint": fingerprint,
                "command": body.command,
                "rationale": body.rationale,
                "audit_reason": audit_reason,
                "status": ApprovalStatus.PENDING.value,
                "note": "",
                "created_at": now,
                "expires_at": now + timedelta(seconds=profile.timeout_seconds),
            }
            try:
                conn.execute(insert(approval_requests).values(**values))
            except IntegrityError:
                raise DispatcherConflict("approval request raced with a duplicate") from None
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == run["id"])
                .values(status=RunStatus.WAITING_APPROVAL.value, updated_at=now)
            )
        approval = self.get(capability, approval_id)
        self.runs.append_system_event(
            run["id"],
            attempt["attempt"],
            kind="approval_request",
            content=json.dumps(
                {
                    "approval_id": approval.id,
                    "tool": approval.tool,
                    "audit_reason": approval.audit_reason,
                },
                ensure_ascii=False,
            ),
            tool_name=approval.tool,
        )
        return approval

    def get(self, capability: str, approval_id: str) -> Approval:
        run, attempt, _profile = self._authorize_capability(capability)
        with self.database.connection() as conn:
            row = conn.execute(
                select(approval_requests).where(
                    approval_requests.c.id == approval_id,
                    approval_requests.c.run_id == run["id"],
                    approval_requests.c.attempt == attempt["attempt"],
                )
            ).mappings().one_or_none()
        if row is None:
            raise DispatcherNotFound("approval request does not exist")
        return self._model(row)

    def consume(self, capability: str, approval_id: str) -> Approval:
        now = utcnow()
        with self.database.transaction() as conn:
            run, attempt, _profile = self._authorize_capability(
                capability, conn=conn, now=now
            )
            row = self._approval_row(conn, approval_id, run["id"], attempt)
            if row["status"] != ApprovalStatus.APPROVED.value:
                raise DispatcherConflict("approval is not available for consumption")
            updated = conn.execute(
                update(approval_requests)
                .where(
                    approval_requests.c.id == approval_id,
                    approval_requests.c.status == ApprovalStatus.APPROVED.value,
                )
                .values(status=ApprovalStatus.CONSUMED.value, consumed_at=now)
            ).rowcount
            if updated != 1:
                raise DispatcherConflict("approval was already consumed")
            self._resume_run(conn, run, attempt, now)
        approval = self.get_for_client(run["client_id"], approval_id)
        self.runs.append_system_event(
            run["id"],
            attempt["attempt"],
            kind="approval_consumed",
            content=json.dumps({"approval_id": approval_id}),
            tool_name=approval.tool,
        )
        return approval

    def pending(self, client_id: str) -> list[Approval]:
        self.expire()
        with self.database.connection() as conn:
            rows = conn.execute(
                select(approval_requests)
                .join(agent_runs, agent_runs.c.id == approval_requests.c.run_id)
                .where(
                    agent_runs.c.client_id == client_id,
                    approval_requests.c.status == ApprovalStatus.PENDING.value,
                )
                .order_by(approval_requests.c.created_at)
            ).mappings().all()
        return [self._model(row) for row in rows]

    def history(self, client_id, run_ids, *, status="all", offset=0, limit=21):
        self.expire()
        conditions = [
            agent_runs.c.client_id == client_id,
            approval_requests.c.run_id.in_(run_ids),
            approval_requests.c.status != ApprovalStatus.PENDING.value,
        ]
        if status == "approved":
            conditions.append(approval_requests.c.status.in_(["approved", "consumed"]))
        elif status != "all":
            conditions.append(approval_requests.c.status == status)
        with self.database.connection() as conn:
            rows = conn.execute(
                select(approval_requests)
                .join(agent_runs, agent_runs.c.id == approval_requests.c.run_id)
                .where(*conditions)
                .order_by(approval_requests.c.created_at.desc(), approval_requests.c.id.desc())
                .offset(offset)
                .limit(limit)
            ).mappings().all()
        return [
            {**self._model(row).model_dump(), "decided_by": row["decided_by"] or ""}
            for row in rows
        ]

    def decide(
        self,
        client_id: str,
        approval_id: str,
        body: ApprovalDecisionRequest,
    ) -> Approval:
        now = utcnow()
        with self.database.transaction() as conn:
            row = conn.execute(
                select(approval_requests)
                .join(agent_runs, agent_runs.c.id == approval_requests.c.run_id)
                .where(
                    approval_requests.c.id == approval_id,
                    agent_runs.c.namespace == self.config.namespace,
                    agent_runs.c.client_id == client_id,
                )
                .with_for_update()
            ).mappings().one_or_none()
            if row is None:
                raise DispatcherNotFound("approval request does not exist")
            if row["status"] not in {
                ApprovalStatus.PENDING.value,
                ApprovalStatus.APPROVED.value,
                ApprovalStatus.DENIED.value,
            }:
                return self._model(row)
            if row["status"] != ApprovalStatus.PENDING.value:
                expected = ApprovalStatus.APPROVED if body.approved else ApprovalStatus.DENIED
                if row["status"] != expected.value:
                    raise DispatcherConflict("approval decision cannot be changed")
                return self._model(row)
            if row["expires_at"] <= now:
                conn.execute(
                    update(approval_requests)
                    .where(approval_requests.c.id == approval_id)
                    .values(status=ApprovalStatus.EXPIRED.value, decided_at=now)
                )
                self._resume_run(
                    conn,
                    run_rows.run_row(conn, row["run_id"], self.config.namespace, lock=False),
                    run_rows.attempt_row(conn, row["run_id"], row["attempt"]),
                    now,
                )
                return self._model(
                    {**row, "status": ApprovalStatus.EXPIRED.value, "decided_at": now}
                )
            status = ApprovalStatus.APPROVED if body.approved else ApprovalStatus.DENIED
            conn.execute(
                update(approval_requests)
                .where(approval_requests.c.id == approval_id)
                .values(
                    status=status.value,
                    note=body.note,
                    decided_by=body.decided_by,
                    decided_at=now,
                )
            )
            run = run_rows.run_row(conn, row["run_id"], self.config.namespace, lock=False)
            attempt = run_rows.attempt_row(conn, row["run_id"], row["attempt"])
            if status is ApprovalStatus.DENIED:
                self._resume_run(conn, run, attempt, now)
        approval = self.get_for_client(client_id, approval_id)
        self.runs.append_system_event(
            row["run_id"],
            row["attempt"],
            kind="approval_decision",
            content=json.dumps(
                {
                    "approval_id": approval_id,
                    "status": approval.status.value,
                    "decided_by": body.decided_by,
                    "note": body.note,
                },
                ensure_ascii=False,
            ),
            tool_name=approval.tool,
        )
        return approval

    def get_for_client(self, client_id: str, approval_id: str) -> Approval:
        with self.database.connection() as conn:
            row = conn.execute(
                select(approval_requests)
                .join(agent_runs, agent_runs.c.id == approval_requests.c.run_id)
                .where(
                    approval_requests.c.id == approval_id,
                    agent_runs.c.client_id == client_id,
                )
            ).mappings().one_or_none()
        if row is None:
            raise DispatcherNotFound("approval request does not exist")
        return self._model(row)

    def expire(self, *, now=None) -> int:
        now = now or utcnow()
        expired = 0
        with self.database.transaction() as conn:
            rows = conn.execute(
                select(approval_requests).where(
                    self.runs.scope(approval_requests.c.run_id),
                    approval_requests.c.status == ApprovalStatus.PENDING.value,
                    approval_requests.c.expires_at <= now,
                )
            ).mappings().all()
            for row in rows:
                conn.execute(
                    update(approval_requests)
                    .where(approval_requests.c.id == row["id"])
                    .values(status=ApprovalStatus.EXPIRED.value, decided_at=now)
                )
                run = run_rows.run_row(conn, row["run_id"], self.config.namespace, lock=False)
                attempt = run_rows.attempt_row(conn, row["run_id"], row["attempt"])
                if attempt["status"] in ACTIVE_ATTEMPT_STATUSES:
                    self._resume_run(conn, run, attempt, now)
                expired += 1
        return expired

    def _authorize_capability(self, token: str, *, conn=None, now=None):
        if not 32 <= len(token) <= 256:
            raise DispatcherAuthError("approval capability is invalid")
        now = now or utcnow()
        owns_connection = conn is None
        context = self.database.connection() if owns_connection else None
        active_conn = context.__enter__() if context is not None else conn
        try:
            attempt = active_conn.execute(
                select(agent_run_attempts).where(
                    self.runs.scope(agent_run_attempts.c.run_id),
                    agent_run_attempts.c.approval_token_hash
                    == hashlib.sha256(token.encode()).hexdigest()
                )
            ).mappings().one_or_none()
            run = (
                run_rows.run_row(active_conn, attempt["run_id"], self.config.namespace, lock=False)
                if attempt is not None
                else None
            )
        finally:
            if context is not None:
                context.__exit__(None, None, None)
        if run is None or attempt is None:
            raise DispatcherAuthError("approval capability is invalid")
        spec = AgentRunSpecV1.model_validate_json(run["spec_json"])
        if not spec.approval_profile:
            raise DispatcherAuthError("approval capability is invalid")
        if (
            attempt["lease_expires_at"] <= now
            or attempt["status"] not in ACTIVE_ATTEMPT_STATUSES
            or run["status"]
            in {RunStatus.CANCELLED.value, RunStatus.FAILED.value, RunStatus.SUCCEEDED.value, RunStatus.YIELDED.value}
        ):
            raise DispatcherAuthError("approval capability is no longer active")
        return run, attempt, spec.approval_profile

    def _reject_pool_credentials(self, payload) -> None:
        if self.runs.pool.redact_data(payload) != payload:
            # Never rewrite a command and then authorize a different binding.
            raise DispatcherStateError("approval payload contains protected credentials")

    @staticmethod
    def _fingerprint(tool: str, command: str) -> str:
        return hashlib.sha256(f"{tool}\0{command}".encode()).hexdigest()

    @staticmethod
    def _model(row) -> Approval:
        return Approval(
            id=row["id"],
            run_id=row["run_id"],
            attempt=row["attempt"],
            tool=row["tool"],
            command=row["command"] or "",
            rationale=row["rationale"] or "",
            audit_reason=row["audit_reason"] or "",
            status=ApprovalStatus(row["status"]),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_at=row["decided_at"],
            consumed_at=row["consumed_at"],
            note=row["note"] or "",
        )



    @staticmethod
    def _approval_row(conn, approval_id: str, run_id: str, attempt):
        row = conn.execute(
            select(approval_requests).where(
                approval_requests.c.id == approval_id,
                approval_requests.c.run_id == run_id,
                approval_requests.c.attempt == attempt["attempt"],
            )
        ).mappings().one_or_none()
        if row is None:
            raise DispatcherNotFound("approval request does not exist")
        return row

    @staticmethod
    def _resume_run(conn, run, attempt, now) -> None:
        if attempt["status"] not in ACTIVE_ATTEMPT_STATUSES:
            return
        if run["status"] not in {
            RunStatus.CANCELLED.value,
            RunStatus.FAILED.value,
            RunStatus.SUCCEEDED.value,
            RunStatus.YIELDED.value,
        }:
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == run["id"])
                .values(status=RunStatus.RUNNING.value, updated_at=now)
            )
