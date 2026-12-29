"""Incremental, text-only generation; transport lifetime owns the direct lease."""

from __future__ import annotations

import json

import anyio
import httpx
from fastapi import HTTPException
from starlette.responses import StreamingResponse

from agent_dispatcher.llm.generation import prepare_request, reserve_generation


class ClosingStreamingResponse(StreamingResponse):
    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            # send() may fail while the generator is suspended at yield.
            with anyio.CancelScope(shield=True):
                await self.body_iterator.aclose()


def async_http_client():
    return httpx.AsyncClient(follow_redirects=False)


class StreamingRedactor:
    """Hold possible credential prefixes across arbitrary token boundaries."""

    def __init__(self, patterns):
        self.patterns = sorted(set(patterns) - {""}, key=len, reverse=True)
        self.max_length = max(map(len, self.patterns), default=0)
        self.pending = ""

    def feed(self, text, *, final=False):
        self.pending += text
        result = []
        i = 0
        while i < len(self.pending):
            rest = self.pending[i : i + self.max_length + 1]
            if not final and any(p.startswith(rest) for p in self.patterns):
                break
            match = next((p for p in self.patterns if rest.startswith(p)), None)
            if match:
                result.append("[REDACTED]")
                i += len(match)
            else:
                result.append(self.pending[i])
                i += 1
        self.pending = self.pending[i:]
        return "".join(result)


async def sse_events(response):
    data = []
    size = 0
    async for line in response.aiter_lines():
        if not line:
            if data:
                yield "\n".join(data)
            data, size = [], 0
        elif line.startswith("data:"):
            value = line[5:].removeprefix(" ")
            size += len(value)
            if size > 2_000_000:
                raise ValueError("oversized event")
            data.append(value)
        elif line.startswith(":") or line.startswith(("event:", "id:", "retry:")):
            continue
        else:
            raise ValueError("malformed SSE")
    if data:
        raise ValueError("unterminated SSE")


async def text_deltas(response, api):
    """Only recognized visible-text fields cross this boundary, never reasoning."""
    saw_text = False
    anthropic_stopped = False
    async for raw in sse_events(response):
        if raw == "[DONE]":
            # A sentinel alone cannot distinguish truncation from successful output.
            raise ValueError("missing finish reason")
        event = json.loads(raw)
        if not isinstance(event, dict) or event.get("error"):
            raise ValueError("invalid event")
        if api != "openai-completions" and not isinstance(event.get("type"), str):
            raise ValueError("missing event type")
        text = None
        complete = False
        if api == "openai-responses":
            kind = event.get("type")
            if kind == "response.output_text.delta":
                text = event["delta"]
            elif kind == "response.completed":
                result = event["response"]
                if result.get("status") != "completed" or result.get(
                    "incomplete_details"
                ):
                    raise ValueError("incomplete response")
                complete = True
            elif kind in {"error", "response.failed", "response.incomplete"}:
                raise ValueError("failed response")
        elif api == "openai-completions":
            choices = event["choices"]
            if choices:
                choice = choices[0]
                text = choice.get("delta", {}).get("content")
                reason = choice.get("finish_reason")
                if reason is not None:
                    if reason != "stop":
                        raise ValueError("incomplete response")
                    complete = True
        elif api == "anthropic-messages":
            kind = event.get("type")
            if kind == "content_block_delta":
                delta = event["delta"]
                if delta.get("type") == "text_delta":
                    text = delta["text"]
            elif kind == "message_delta":
                reason = event["delta"].get("stop_reason")
                if reason is not None:
                    if reason not in {"end_turn", "stop_sequence"}:
                        raise ValueError("incomplete response")
                    anthropic_stopped = True
            elif kind == "message_stop":
                if not anthropic_stopped:
                    raise ValueError("missing stop reason")
                complete = True
            elif kind == "error":
                raise ValueError("failed response")
        else:
            raise ValueError("unsupported protocol")
        if text is not None:
            if not isinstance(text, str):
                raise ValueError("invalid text")
            saw_text = saw_text or bool(text.strip())
            if text:
                yield text
        if complete:
            if not saw_text:
                raise ValueError("empty response")
            return
    raise ValueError("abrupt EOF")


def encode(event):
    return json.dumps(event, ensure_ascii=False) + "\n"


async def generate_events(pool, client_id, body):
    identity = None
    client = None
    response = None
    transport_closed = True
    terminal = None
    redactor = None
    try:
        # Shield assignment too: a completed thread must never lose its lease identity.
        with anyio.CancelScope(shield=True):
            route, (identity, binding, secret) = await anyio.to_thread.run_sync(
                reserve_generation, pool, client_id, body
            )
        patterns = await anyio.to_thread.run_sync(pool.redaction_patterns)
        # Include the reserved version even if the registry rotated meanwhile.
        patterns.update(
            {
                secret,
                json.dumps(secret, ensure_ascii=False)[1:-1],
                json.dumps(secret, ensure_ascii=True)[1:-1],
            }
        )
        redactor = StreamingRedactor(patterns)
        api, url, headers, payload = prepare_request(route, binding, secret, body)
        payload["stream"] = True
        yield encode({"type": "status", "stage": "connecting"})
        client = async_http_client()
        transport_closed = False
        request = client.build_request(
            "POST", url, json=payload, headers=headers, timeout=body.timeout_seconds
        )
        response = await client.send(request, stream=True)
        response.raise_for_status()
        yield encode({"type": "status", "stage": "waiting"})
        async for text in text_deltas(response, api):
            safe = redactor.feed(text)
            if safe:
                yield encode({"type": "delta", "text": safe})
        safe = redactor.feed("", final=True)
        if safe:
            yield encode({"type": "delta", "text": safe})
        terminal = {"type": "done", "model_id": body.model_id}
    except HTTPException as exc:
        terminal = {
            "type": "error",
            "status_code": exc.status_code,
            "message": exc.detail,
        }
    except httpx.TimeoutException:
        terminal = {
            "type": "error",
            "status_code": 504,
            "message": "Model request timed out",
        }
    except (
        httpx.HTTPError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
    ):
        terminal = {
            "type": "error",
            "status_code": 502,
            "message": "Model generation failed or returned incomplete output",
        }
    finally:
        with anyio.CancelScope(shield=True):
            try:
                try:
                    if response is not None:
                        await response.aclose()
                finally:
                    if client is not None:
                        await client.aclose()
                    transport_closed = True
            finally:
                if identity is not None and transport_closed:
                    await anyio.to_thread.run_sync(pool.release_direct, identity)
    if terminal is not None:
        # On failure, discard ambiguous credential prefixes rather than exposing them.
        yield encode(terminal)


def generate_stream(pool, client_id, body):
    return ClosingStreamingResponse(
        generate_events(pool, client_id, body),
        media_type="application/x-ndjson",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
