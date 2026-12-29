from __future__ import annotations

import json
from importlib.resources import files

import httpx
from dispatcher_contracts import ApprovalClassification
from fastapi import HTTPException
from pydantic import ValidationError

from agent_dispatcher.approvals.closed_judge import (
    evaluate_closed_answers,
    parse_strict_json,
)
from agent_dispatcher.approvals.local_commands import is_local_read
from agent_dispatcher.approvals.shell_inspect import deterministic_risk_reason
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm import generation
from agent_dispatcher.llm.pool import PoolConfigError

CLASSIFIER_SYSTEM_PROMPT = (
    files("agent_dispatcher.approvals")
    .joinpath("prompts", "approval-classifier.md")
    .read_text(encoding="utf-8")
)
# Static gateway config predates the registry protocol names.
STATIC_PROTOCOLS = {
    "anthropic": "anthropic-messages",
    "openai-completions": "openai-completions",
    "openai-responses": "openai-responses",
}
STATIC_MAX_TOKENS = 1200
# Pi waits 20 s per approval request; leave room for auth and persistence.
DEFAULT_TIMEOUT_SECONDS = 12


class EgressClassifier:
    def __init__(
        self,
        config: DispatcherConfig,
        *,
        pool=None,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config.approval_classifier
        # registry_model calls lease quota from the same pool as runs and reports.
        self.pool = pool
        self.client = client or httpx.Client()
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def configured(self, model_ids=()) -> bool:
        return bool(model_ids) or self.config is not None

    def classify(
        self,
        tool: str,
        command: str,
        *,
        context: dict | None = None,
        client_id: str | None = None,
        model_ids: list[str] | tuple[str, ...] = (),
    ) -> ApprovalClassification:
        risk = deterministic_risk_reason(tool, command)
        if risk is not None:
            return ApprovalClassification(
                external=True, requires_approval=True, reason=risk
            )
        if is_local_read(tool, command):
            return ApprovalClassification(external=False, requires_approval=False, reason="确定性检查：仅本地只读操作，不触发外连审批。")
        config = self.config
        if not self.configured(model_ids):
            return ApprovalClassification(
                external=True, reason="外连分类器未配置，按疑似外发处理。"
            )
        # The Run's model-center pool wins; the static config is a fallback.
        if not model_ids and config.registry_model:
            model_ids = [config.registry_model]
        timeout = config.timeout_seconds if config else DEFAULT_TIMEOUT_SECONDS
        body = generation.GenerateRequest(
            model_id=model_ids[0] if model_ids else config.model,
            system_prompt=CLASSIFIER_SYSTEM_PROMPT,
            user_message=json.dumps(
                {"tool": tool, "command": command, "execution_context": context},
                ensure_ascii=False,
            ),
            timeout_seconds=timeout,
        )
        try:
            if model_ids:
                pool = self.pool
                route = reserved = None
                for model_id in model_ids:
                    with pool.lock:
                        try:
                            route = pool.model_route(model_id)
                            reserved = pool.reserve_direct(route, client_id, timeout)
                        except PoolConfigError:
                            reserved = None
                    if reserved is not None:
                        break
                if reserved is None:
                    return ApprovalClassification(
                        external=True,
                        reason=(
                            f"审核模型 {'、'.join(model_ids)} 未注册、未绑定网关"
                            "或额度已满，按疑似外发处理。"
                        ),
                    )
                text = generation.complete(pool, route, reserved, body)
            else:
                text = self._static_text(body)
            analysis = parse_strict_json(text)
            if "closed_answers" in analysis:
                return evaluate_closed_answers(
                    analysis["closed_answers"],
                    reason=analysis.get("reason") or "",
                )
            if type(analysis.get("external")) is not bool:
                raise ValueError("classification must include a boolean decision")
            # Only the closed answers let the server compute consent itself; a
            # reply without them never waives approval on the model's say-so.
            analysis["requires_approval"] = True
            return ApprovalClassification.model_validate(analysis)
        except (
            HTTPException,
            httpx.HTTPError,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
            ValidationError,
        ):
            return ApprovalClassification(
                external=True, reason="AI 分析暂不可用，仍需人工核对命令；不自动放行。"
            )

    def _static_text(self, body) -> str:
        config = self.config
        base = config.base_url.rstrip("/")
        api, url, headers, payload = generation.prepare_request(
            {
                "api": STATIC_PROTOCOLS[config.api],
                "max_tokens": STATIC_MAX_TOKENS,
                "thinking": None,
            },
            # Static gateways are always addressed under /v1.
            {
                "upstream_model": config.model,
                "base_url": base if base.endswith("/v1") else base + "/v1",
            },
            config.api_key.get_secret_value(),
            body,
        )
        if api != "openai-responses":
            payload["temperature"] = 0
        if config.disable_thinking and api == "openai-completions":
            payload["thinking"] = {"type": "disabled"}
        response = self.client.post(
            url, headers=headers, json=payload, timeout=config.timeout_seconds
        )
        response.raise_for_status()
        return generation.output_text(api, response.json())
