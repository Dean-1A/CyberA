from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import UTC

import httpx
from dispatcher_contracts import (
    AgentRunSpecV1,
    Approval,
    ApprovalDecisionRequest,
    Capabilities,
    CreateRunRequest,
    ExecutionEnvironment,
    GetRunsRequest,
    LlmCapacity,
    Run,
)
from dispatcher_contracts.registry import LlmModelDirectory

from cyber_agent.persistence.scope import validate_namespace


@dataclass(frozen=True, slots=True)
class DispatcherServerConfig:
    base_url: str
    token: str = field(repr=False)
    callback_token: str = field(repr=False)
    runtime_kind: str = "docker"
    # No deployment-wide profile: each scene resolves its own
    # (binding.runtime_configuration).
    runtime_profile: str = ""
    worker_profile: str = "pi-primary"
    interval_seconds: float = 1.0
    project_timeout_seconds: int = 14_400
    max_scenario_attempts: int = 3
    admin_token: str = field(default="", repr=False)
    namespace: str = "default"

    def __post_init__(self):
        validate_namespace(self.namespace)
        if self.runtime_kind != "docker":
            raise ValueError("only Docker execution is supported")

    @classmethod
    def from_env(cls) -> DispatcherServerConfig | None:
        base_url = os.environ.get("CYBER_AGENT_DISPATCHER_URL", "").strip()
        token = os.environ.get("CYBER_AGENT_DISPATCHER_TOKEN", "").strip()
        callback_token = os.environ.get(
            "CYBER_AGENT_DISPATCHER_CALLBACK_TOKEN", ""
        ).strip()
        if not base_url and not token and not callback_token:
            return None
        if not base_url or not token or not callback_token:
            raise RuntimeError(
                "CYBER_AGENT_DISPATCHER_URL, CYBER_AGENT_DISPATCHER_TOKEN and "
                "CYBER_AGENT_DISPATCHER_CALLBACK_TOKEN must be configured together"
            )
        return cls(
            base_url=base_url.rstrip("/"),
            namespace=os.getenv("CYBER_AGENT_NAMESPACE", "default"),
            token=token,
            callback_token=callback_token,
            admin_token=os.environ.get(
                "CYBER_AGENT_DISPATCHER_ADMIN_TOKEN", ""
            ).strip(),
            runtime_kind=os.environ.get(
                "CYBER_AGENT_DISPATCHER_RUNTIME_KIND", "docker"
            ),
            worker_profile=os.environ.get(
                "CYBER_AGENT_DISPATCHER_WORKER_PROFILE", "pi-primary"
            ),
            interval_seconds=float(
                os.environ.get("CYBER_AGENT_ORCHESTRATOR_INTERVAL", "1")
            ),
            project_timeout_seconds=int(
                os.environ.get("CYBER_AGENT_PROJECT_TIMEOUT", "14400")
            ),
            max_scenario_attempts=int(
                os.environ.get("CYBER_AGENT_MAX_SCENARIO_ATTEMPTS", "3")
            ),
        )


def _approval(payload: dict) -> Approval:
    approval = Approval.model_validate(payload)
    # Dispatcher persists UTC in timezone-naive SQL columns. Preserve that
    # meaning on the browser-facing wire instead of treating it as local time.
    return approval.model_copy(
        update={
            name: value.replace(tzinfo=UTC)
            for name in ("created_at", "expires_at", "decided_at", "consumed_at")
            if (value := getattr(approval, name)) is not None and value.tzinfo is None
        }
    )


class DispatcherClient:
    def __init__(
        self,
        config: DispatcherServerConfig,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config
        self._owns_client = client is None
        self.client = client or httpx.Client(
            base_url=config.base_url,
            headers={"Authorization": f"Bearer {config.token}"},
            timeout=30,
        )
        self.client.headers["X-Dispatcher-Namespace"] = config.namespace

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def get_llm_capacity(self) -> LlmCapacity:
        response = self.client.get("/v1/llm/capacity", timeout=5)
        response.raise_for_status()
        return LlmCapacity.model_validate(response.json())

    def get_llm_models(self) -> LlmModelDirectory:
        response = self.client.get("/v1/llm/models", timeout=5)
        response.raise_for_status()
        return LlmModelDirectory.model_validate(response.json())

    def capabilities(self) -> Capabilities:
        response = self.client.get("/v1/capabilities", timeout=5)
        response.raise_for_status()
        return Capabilities.model_validate(response.json())

    def create_run(self, spec: AgentRunSpecV1) -> Run:
        if (
            spec.execution.agent_budget is not None
            or spec.execution.settlement
            or spec.live_tools
        ):
            capabilities = self.capabilities()
            if (
                spec.execution.agent_budget is not None or spec.execution.settlement
            ) and spec.worker_profile not in capabilities.agent_budget_worker_profiles:
                raise RuntimeError("Dispatcher worker does not support Agent budgets")
            if (
                spec.live_tools
                and spec.worker_profile not in capabilities.live_tools_worker_profiles
            ):
                raise RuntimeError(
                    "Dispatcher worker does not support nonterminal tools"
                )
        response = self.client.post(
            "/v1/runs",
            json=CreateRunRequest(spec=spec).model_dump(mode="json"),
        )
        response.raise_for_status()
        return Run.model_validate(response.json())

    def get_run(self, run_id: str, *, timeout: float | None = None) -> Run:
        response = self.client.get(f"/v1/runs/{run_id}", **({"timeout": timeout} if timeout is not None else {}))
        response.raise_for_status()
        return Run.model_validate(response.json())

    def get_runs(self, run_ids: list[str]) -> list[Run]:
        runs = []
        for start in range(0, len(run_ids), 500):
            chunk = run_ids[start : start + 500]
            response = self.client.post(
                "/v1/runs/query",
                json=GetRunsRequest(run_ids=chunk).model_dump(mode="json"),
            )
            response.raise_for_status()
            runs.extend(Run.model_validate(item) for item in response.json())
        return runs

    def get_events(
        self, run_id: str, *, since: int = 0, limit: int = 2000
    ) -> list[dict]:
        response = self.client.get(
            f"/v1/runs/{run_id}/events", params={"since": since, "limit": limit}
        )
        response.raise_for_status()
        payload = response.json()
        events = payload.get("events") if isinstance(payload, dict) else None
        return events if isinstance(events, list) else []

    def event_window(self, run_ids, **position):
        response = self.client.post("/v1/runs/event-window", json={"run_ids": run_ids, **position})
        response.raise_for_status()
        return response.json()

    def event_search(self, run_ids, **params):
        response = self.client.post("/v1/runs/event-search", json={"run_ids": run_ids, **params})
        response.raise_for_status()
        return response.json()

    def pending_approvals(self) -> list[Approval]:
        response = self.client.get("/v1/approvals")
        response.raise_for_status()
        return [_approval(item) for item in response.json()]

    def approval_history(self, run_ids, *, status="all", offset=0, limit=21):
        response = self.client.post(
            "/v1/approvals/history",
            json={
                "run_ids": run_ids,
                "status": status,
                "offset": offset,
                "limit": limit,
            },
        )
        response.raise_for_status()
        return [
            {
                **_approval(
                    {key: value for key, value in item.items() if key != "decided_by"}
                ).model_dump(),
                "decided_by": item.get("decided_by", ""),
            }
            for item in response.json()
        ]

    def decide_approval(
        self, approval_id: str, decision: ApprovalDecisionRequest
    ) -> Approval:
        response = self.client.post(
            f"/v1/approvals/{approval_id}/decision",
            json=decision.model_dump(mode="json"),
        )
        response.raise_for_status()
        return _approval(response.json())

    def enqueue_control(
        self,
        run_id: str,
        kind: str,
        message: str,
        *,
        expected_attempt: int | None = None,
    ) -> dict:
        response = self.client.post(
            f"/v1/runs/{run_id}/control",
            json={
                "kind": kind,
                "message": message,
                "expected_attempt": expected_attempt,
            },
        )
        response.raise_for_status()
        return response.json()

    def cancel_run(
        self,
        run_id: str,
        reason: str,
        *,
        environment_action: str = "stop",
        spec: AgentRunSpecV1 | None = None,
        timeout: float | None = None,
        expected_attempt: int | None = None,
    ) -> Run:
        payload = {"reason": reason, "environment_action": environment_action}
        if spec is not None:
            payload["spec"] = spec.model_dump(mode="json")
        if expected_attempt is not None:
            payload["expected_attempt"] = expected_attempt
        response = self.client.post(
            f"/v1/runs/{run_id}/cancel",
            json=payload,
            **({"timeout": timeout} if timeout is not None else {}),
        )
        response.raise_for_status()
        return Run.model_validate(response.json())

    def browser_environment(self, project_id):
        response = self.client.get(f"/v1/projects/{project_id}/browser/environment")
        if response.status_code == 404:  # Earlier Dispatchers cannot provision idle browsers.
            return None
        response.raise_for_status()
        return response.json()["environment_id"]

    def prepare_browser(self, project_id, *, timeout=90, **payload):
        response = self.client.post(f"/v1/projects/{project_id}/browser/prepare",
                                    json=payload, timeout=timeout)
        return self._browser_result(response)

    def browser_command(
        self, run_id: str, attempt: int, operation: str, *,
        epoch: str | None = None, request_id: str | None = None,
        arguments: dict | None = None, project_id: str | None = None,
        timeout: float = 65,
    ) -> dict:
        path = f"/v1/projects/{project_id}/browser/input/{run_id}" if project_id else f"/v1/runs/{run_id}/browser"
        response = self.client.post(
            path, timeout=timeout,
            json={"attempt": attempt, "operation": operation, "epoch": epoch,
                  "request_id": request_id, "arguments": arguments or {}},
        )
        return self._browser_result(response)

    @staticmethod
    def _browser_result(response):
        response.raise_for_status()
        try:
            payload = response.json()
        except ValueError as exc:
            raise RuntimeError("Dispatcher returned an invalid browser response") from exc
        if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(payload.get("result"), dict):
            raise RuntimeError("Dispatcher returned an invalid browser response")
        return payload["result"]

    def get_resume_checks(self, run_ids: list[str]) -> dict:
        checks = []
        for offset in range(0, len(run_ids), 100):
            response = self.client.post(
                "/v1/runs/resume-check", json={"run_ids": run_ids[offset:offset + 100]}
            )
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict) or not isinstance(payload.get("checks"), list):
                raise RuntimeError("Dispatcher returned an invalid resume-check response")
            checks.extend(payload["checks"])
        return {"checks": checks}

    def get_environment(self, environment_id: str) -> ExecutionEnvironment:
        response = self.client.get(f"/v1/environments/{environment_id}")
        response.raise_for_status()
        return ExecutionEnvironment.model_validate(response.json())

    def read_report_artifact(self, run_id: str, attempt: int, path: str) -> bytes:
        response = self.client.get(f"/v1/runs/{run_id}/report-artifact", params={"attempt": attempt, "path": path})
        response.raise_for_status()
        return response.content

    def stop_environment(self, environment_id: str) -> ExecutionEnvironment:
        response = self.client.post(f"/v1/environments/{environment_id}/stop")
        response.raise_for_status()
        return ExecutionEnvironment.model_validate(response.json())

    def destroy_environment(self, environment_id: str) -> ExecutionEnvironment:
        response = self.client.post(f"/v1/environments/{environment_id}/destroy")
        response.raise_for_status()
        return ExecutionEnvironment.model_validate(response.json())
