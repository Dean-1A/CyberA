"""Synchronous, quota-accounted generation using registry-only credentials."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from agent_dispatcher.llm.capacity import authorized_combinations
from agent_dispatcher.llm.pool import PoolConfigError


class GenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model_id: str = Field(min_length=1, max_length=128)
    system_prompt: str = Field(max_length=1_000_000)
    user_message: str = Field(min_length=1, max_length=1_000_000)
    max_tokens: int | None = Field(default=None, ge=1, le=1_000_000)
    timeout_seconds: float = Field(default=300, gt=0, le=300)


def http_client():
    # One transport per request: close it BEFORE relinquishing its occupancy.
    return httpx.Client(follow_redirects=False)


def request_payload(api, model, body, max_tokens):
    messages = [{"role": "user", "content": body.user_message}]
    common = {"model": model, "max_tokens": max_tokens}
    if api == "openai-responses":
        return "/responses", {
            "model": model,
            "instructions": body.system_prompt,
            "input": body.user_message,
            "max_output_tokens": max_tokens,
        }
    if api == "openai-completions":
        return "/chat/completions", common | {
            "messages": [
                {"role": "system", "content": body.system_prompt},
                *messages,
            ]
        }
    if api == "anthropic-messages":
        return "/messages", common | {
            "system": body.system_prompt,
            "messages": messages,
        }
    raise ValueError("unsupported protocol")


def output_text(api, payload):
    if api == "openai-responses":
        if payload.get("status") != "completed" or payload.get("incomplete_details"):
            raise ValueError("incomplete response")
        text = "".join(
            part["text"]
            for item in payload["output"]
            if item.get("type") == "message"
            for part in item.get("content", [])
            if part.get("type") == "output_text"
        )
    elif api == "openai-completions":
        choice = payload["choices"][0]
        if choice.get("finish_reason") != "stop":
            raise ValueError("incomplete response")
        text = choice["message"]["content"]
    else:
        if payload.get("stop_reason") not in {"end_turn", "stop_sequence"}:
            raise ValueError("incomplete response")
        text = "".join(
            item["text"] for item in payload["content"] if item.get("type") == "text"
        )
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty response")
    return text


def reserve_generation(pool, client_id, body):
    with pool.lock:
        combinations = [
            (worker, model)
            for worker, _, model in authorized_combinations(pool, client_id)
            if model["model_id"] == body.model_id
        ]
        if not combinations:
            raise HTTPException(403, "Model is not authorized")
        try:
            route = pool.route(combinations[0][0], body.model_id)
            reserved = pool.reserve_direct(route, client_id, body.timeout_seconds)
        except (PoolConfigError, ValueError):
            raise HTTPException(503, "Model configuration unavailable") from None
        if reserved is None:
            raise HTTPException(429, "Model capacity unavailable")
    return route, reserved


def thinking_payload(api, model, level, max_tokens):
    """Small wire adapter for agents/pi/provider.ts and Pi's native serializers.

    Use the upstream ID, not the registry alias or gateway hostname. Keep the
    provider case matrix in test_pi_model_compat.py as the shared regression oracle.
    No tool/history or reasoning-output fields are needed for text generation.
    """
    if level is None:
        return {}
    if level not in {"off", "minimal", "low", "medium", "high", "xhigh", "max"}:
        raise ValueError("unsupported thinking level")
    enabled = level != "off"
    effort = level if enabled else "none"
    name = model.lower().replace("_", ".")
    if api == "openai-responses":
        return {"reasoning": {"effort": effort}}
    if api == "openai-completions":
        if re.search(r"(?:^|[-/])glm-(?:5(?:\.\d+)?|4\.[67])(?:$|-)", name):
            result = {
                "thinking": {"type": "enabled", "clear_thinking": False}
                if enabled
                else {"type": "disabled"}
            }
            if enabled and re.search(r"(?:^|[-/])glm-5\.[23](?:$|-)", name):
                result["reasoning_effort"] = effort
            return result
        if re.search(r"(?:^|[-/])deepseek-", name):
            result = {"thinking": {"type": "enabled" if enabled else "disabled"}}
            if enabled:
                result["reasoning_effort"] = effort
            return result
        if re.search(r"(?:^|[-/])qwen3\.", name):
            return {"enable_thinking": enabled}
        # Includes Kimi K3: standard effort, never Anthropic's thinking object.
        return {"reasoning_effort": effort}
    if api == "anthropic-messages":
        if not enabled:
            return {"thinking": {"type": "disabled"}}
        # Pi's budgets, retaining 1024 answer tokens without exceeding the
        # caller/registry cap. Reject an impossible budget rather than silently
        # disabling requested thinking or sending an invalid provider request.
        budget = min(
            {"minimal": 1024, "low": 2048, "medium": 8192}.get(level, 16384),
            max_tokens - 1024,
        )
        if budget < 1024:
            raise ValueError("insufficient output budget for thinking")
        return {"thinking": {"type": "enabled", "budget_tokens": budget}}
    raise ValueError("unsupported protocol")


def prepare_request(route, binding, secret, body):
    api = route["api"]
    suffix, payload = request_payload(
        api,
        binding["upstream_model"],
        body,
        route["max_tokens"]
        if body.max_tokens is None
        else min(body.max_tokens, route["max_tokens"]),
    )
    payload.update(
        thinking_payload(
            api,
            binding["upstream_model"],
            route.get("thinking"),
            payload.get("max_tokens", payload.get("max_output_tokens")),
        )
    )
    base = binding["base_url"].rstrip("/")
    if not urlsplit(base).path:
        base += "/v1"
    headers = {"Authorization": f"Bearer {secret}"}
    if api == "anthropic-messages":
        headers = {"x-api-key": secret, "anthropic-version": "2023-06-01"}
    return api, base + suffix, headers, payload


def generate(pool, client_id, body):
    route, reserved = reserve_generation(pool, client_id, body)
    # Generated text is the only upstream content returned, with registry secrets redacted.
    return {"text": complete(pool, route, reserved, body), "model_id": body.model_id}


def complete(pool, route, reserved, body):
    """Run one reserved direct call; quota is released once the transport closes."""
    identity, binding, secret = reserved
    transport_closed = True
    try:
        api, url, headers, payload = prepare_request(route, binding, secret, body)
        client = http_client()
        transport_closed = False
        try:
            response = client.post(
                url,
                json=payload,
                headers=headers,
                timeout=body.timeout_seconds,
            )
            response.raise_for_status()
            text = output_text(api, response.json())
        finally:
            client.close()
            transport_closed = True
        return pool.redact(text)
    except httpx.TimeoutException:
        raise HTTPException(504, "Model request timed out") from None
    except (
        httpx.HTTPError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
    ):
        raise HTTPException(
            502, "Model generation failed or returned incomplete output"
        ) from None
    finally:
        if transport_closed:
            pool.release_direct(identity)
