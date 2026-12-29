"""Agent budget telemetry for one execution.

The worker extension enforces the budget; the executor only records what it
reports, stops a worker whose cleanup overruns, and settles the final artifact.
"""

from __future__ import annotations

import json
import secrets
import time

from dispatcher_contracts import AgentBudget, BudgetUsage, YieldReason

from agent_dispatcher.runs.cancellation import RunCancellation
from agent_dispatcher.runs.models import ClaimedRun


class BudgetObserver:
    def __init__(self, service, claimed: ClaimedRun, cancellation: RunCancellation, root: str):
        execution = claimed.spec.execution
        self.service = service
        self.claimed = claimed
        self.cancellation = cancellation
        self.limits = execution.agent_budget
        self.enabled = self.limits is not None or execution.settlement
        self.nonce = secrets.token_hex(16)
        self.path = f"{root}/budget.json"
        self.usage: BudgetUsage | None = None
        self._started: float | None = None
        self._yield_seen: float | None = None

    def env(self) -> dict[str, str]:
        if not self.enabled:
            return {}
        return {
            "AGENT_DISPATCHER_AGENT_BUDGET": (self.limits or AgentBudget()).model_dump_json(),
            "AGENT_DISPATCHER_BUDGET_PATH": self.path,
            "AGENT_DISPATCHER_EXECUTION_NONCE": self.nonce,
            "AGENT_DISPATCHER_SETTLEMENT": "1" if self.claimed.spec.execution.settlement else "0",
        }

    def observe(self, events) -> None:
        if not self.enabled or self.cancellation.reason is not None:
            return
        for event in events:
            if event.kind != "phase":
                continue
            try:
                body = json.loads(event.content)
                if body.get("phase") != "agent_budget":
                    continue
                usage = BudgetUsage.model_validate(
                    {k: v for k, v in body.items() if k not in {"phase", "state"}}
                )
            except (ValueError, AttributeError):
                continue
            self.service.record_budget(self.claimed, usage)
            self.usage = usage
            if self._started is None:
                self._started = time.monotonic() - usage.elapsed_seconds
            if usage.yield_reason and self._yield_seen is None:
                self._yield_seen = time.monotonic()

    def overdue(self) -> str | None:
        """Why the worker must be stopped, once budget cleanup overruns."""
        if not self.enabled or self._started is None:
            return None
        if self._yield_seen is not None and time.monotonic() >= self._yield_seen + 5:
            return "Agent yield cleanup exceeded 5 seconds"
        limits = self.limits
        if limits and limits.max_seconds and time.monotonic() >= self._started + limits.max_seconds + 5:
            external_wait = self.service.execution_wait_seconds(
                self.claimed.run_id, self.claimed.attempt
            )
            if time.monotonic() >= self._started + limits.max_seconds + external_wait + 5:
                return "Agent time budget cleanup exceeded 5 seconds"
        return None

    def settle(self, marker: str | None, *, has_result: bool) -> None:
        """Record the final usage from the budget artifact, if the worker wrote one."""
        if marker:
            record = json.loads(marker)
            if (
                record.get("run_id"),
                record.get("attempt"),
                record.get("nonce"),
            ) != (self.claimed.run_id, self.claimed.attempt, self.nonce):
                raise RuntimeError("budget record belongs to another execution")
            self.usage = BudgetUsage.model_validate(record["usage"])
        if self.overdue() and self.usage and not self.usage.yield_reason:
            self.usage = self.usage.model_copy(update={"yield_reason": YieldReason.TIME_BUDGET})
        if self.usage:
            # A durable valid result takes precedence over the budget boundary.
            if has_result:
                self.usage = self.usage.model_copy(update={"yield_reason": None})
            self.service.record_budget(self.claimed, self.usage)
