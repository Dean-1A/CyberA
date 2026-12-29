#!/usr/bin/env python3
"""Dependency-free, schema-driven stdio MCP result recorder."""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2024-11-05"
# Above the Dispatcher's own bounded wait for the business owner (10 s default).
PREFLIGHT_TIMEOUT_SECONDS = 15
# Repairable rejections returned to the Agent per attempt. Past this, results
# are recorded unchecked and the durable result callback decides, as before.
MAX_REPAIRABLE_REJECTIONS = 5


class ResultToolError(RuntimeError):
    pass


def load_tools(path: str) -> list[dict[str, Any]]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ResultToolError("result tool definitions are unavailable") from exc
    if not isinstance(payload, list) or not payload:
        raise ResultToolError("result tool definitions must be a non-empty array")
    tools: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            raise ResultToolError("invalid result tool definition")
        name = item.get("name")
        schema = item.get("inputSchema")
        if not isinstance(name, str) or not name or not isinstance(schema, dict):
            raise ResultToolError("invalid result tool definition")
        tools.append(item)
    return tools


class LocalResultStore:
    def __init__(self, run_id: str, result_path: str) -> None:
        self.run_id = run_id
        self.result_path = Path(result_path)

    def accept(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        payload = {"tool_name": tool_name, "arguments": arguments}
        existing = self._read()
        if existing is not None and existing != payload:
            raise ResultToolError("a different result was already recorded")
        self.result_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.result_path.with_suffix(self.result_path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        temporary.replace(self.result_path)
        return {
            "accepted": True,
            "run_id": self.run_id,
            "message": "Result recorded. Stop the task now.",
        }

    def recorded(self) -> dict[str, Any] | None:
        return self._read()

    def _read(self) -> dict[str, Any] | None:
        try:
            text = self.result_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ResultToolError("existing result file cannot be read") from exc
        if not text.strip():
            return None
        try:
            payload = json.loads(text)
        except ValueError as exc:
            raise ResultToolError("existing result file is invalid") from exc
        return payload if isinstance(payload, dict) else None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ResultPreflight:
    """Ask the Dispatcher whether the business owner would accept a result.

    Only a repairable rejection changes behaviour: the Agent gets the reason
    as a tool error and keeps working. Every other outcome, including an
    unreachable, slow or older Dispatcher or business owner, records the
    result as before; the durable result callback still decides.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        attempt: int,
        counter_path: Path,
        *,
        limit: int = MAX_REPAIRABLE_REJECTIONS,
        timeout: float = PREFLIGHT_TIMEOUT_SECONDS,
    ) -> None:
        self.url = base_url.rstrip("/") + "/result-preflight"
        self.token, self.attempt = token, attempt
        self.counter_path, self.limit, self.timeout = counter_path, limit, timeout
        self.opener = urllib.request.build_opener(NoRedirect)

    @classmethod
    def from_env(cls, env, result_path: str) -> ResultPreflight | None:
        base = env.get("AGENT_DISPATCHER_WORKER_BASE_URL", "")
        token = env.get("AGENT_DISPATCHER_WORKER_TOKEN", "")
        try:
            attempt = int(env.get("AGENT_DISPATCHER_ATTEMPT", ""))
        except ValueError:
            return None
        if not base or not token or attempt < 1:
            return None  # No attempt capability: record unchecked as before.
        path = Path(result_path)
        # Beside the attempt's result file, so a restarted server keeps the count.
        return cls(base, token, attempt, path.with_name(path.name + ".preflight"))

    def rejection(self, tool_name: str, arguments: dict[str, Any]) -> str | None:
        """Return the Agent-facing reason for a repairable rejection, else None."""
        used = self._rejections()
        if used >= self.limit:
            return None
        verdict = self._request(tool_name, arguments)
        if (
            not isinstance(verdict, dict)
            or verdict.get("checked") is not True
            or verdict.get("accepted") is not False
            or verdict.get("repairable") is not True
            or not isinstance(verdict.get("message"), str)
        ):
            return None
        used += 1
        self._store(used)
        return (
            f"Result not accepted: {verdict['message'] or 'the result was rejected'}\n"
            f"Nothing was recorded. Fix this and call {tool_name} again; "
            f"do not stop yet (repairable rejection {used} of {self.limit})."
        )

    def _request(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        body = json.dumps(
            {"attempt": self.attempt, "tool_name": tool_name, "arguments": arguments},
            ensure_ascii=False,
        ).encode()
        request = urllib.request.Request(
            self.url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return json.loads(response.read(1_000_000))
        except Exception:  # noqa: BLE001 - any failure means "record as before"
            return None

    def _rejections(self) -> int:
        try:
            return int(self.counter_path.read_text(encoding="utf-8").strip() or 0)
        except (OSError, ValueError):
            return 0

    def _store(self, value: int) -> None:
        try:
            self.counter_path.parent.mkdir(parents=True, exist_ok=True)
            self.counter_path.write_text(str(value), encoding="utf-8")
        except OSError:
            pass


def submit(
    store: LocalResultStore,
    preflight: ResultPreflight | None,
    tool_name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    # An existing result is final: replaying it stays idempotent and a
    # different one is refused locally, both without asking again.
    if preflight is not None and store.recorded() is None:
        reason = preflight.rejection(tool_name, arguments)
        if reason is not None:
            raise ResultToolError(reason)
    return store.accept(tool_name, arguments)


class StdioTransport:
    def __init__(self) -> None:
        self.ndjson: bool | None = None

    def read(self, stream) -> dict[str, Any] | None:
        if self.ndjson is None:
            first = stream.readline()
            if not first:
                return None
            if first.lstrip().startswith(b"{"):
                self.ndjson = True
                return self._parse(first)
            self.ndjson = False
            return self._read_content_length(stream, first)
        if self.ndjson:
            line = stream.readline()
            return self._parse(line) if line else None
        return self._read_content_length(stream)

    def write(self, stream, message: dict[str, Any]) -> None:
        body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode()
        if self.ndjson:
            stream.write(body + b"\n")
        else:
            stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        stream.flush()

    @staticmethod
    def _parse(raw: bytes) -> dict[str, Any]:
        value = json.loads(raw.decode())
        if not isinstance(value, dict):
            raise ResultToolError("invalid JSON-RPC message")
        return value

    def _read_content_length(self, stream, first: bytes | None = None):
        headers: dict[str, str] = {}
        while True:
            line = first if first is not None else stream.readline()
            first = None
            if not line:
                return None
            if line in {b"\n", b"\r\n"}:
                break
            key, _, value = line.decode().partition(":")
            headers[key.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            raise ResultToolError("missing Content-Length")
        return self._parse(stream.read(length))


def serve(stdin=None, stdout=None) -> None:
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    run_id = os.environ.get("AGENT_DISPATCHER_RUN_ID", "")
    tools = load_tools(os.environ.get("AGENT_DISPATCHER_RESULT_TOOLS_PATH", ""))
    allowed = {item["name"] for item in tools}
    result_path = os.environ.get(
        "AGENT_DISPATCHER_RESULT_PATH", "/tmp/agent-dispatcher/result.json"
    )
    store = LocalResultStore(run_id, result_path)
    preflight = ResultPreflight.from_env(os.environ, result_path)
    transport = StdioTransport()
    while True:
        message = transport.read(stdin)
        if message is None:
            return
        method = message.get("method")
        msg_id = message.get("id")
        if msg_id is None:
            continue
        try:
            if method == "initialize":
                params = message.get("params") or {}
                result: Any = {
                    "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "agent-dispatcher-result", "version": "1"},
                }
            elif method == "tools/list":
                result = {"tools": tools}
            elif method == "tools/call":
                params = message.get("params") or {}
                name = params.get("name")
                arguments = params.get("arguments") or {}
                if name not in allowed or not isinstance(arguments, dict):
                    raise ResultToolError("result tool call is not allowed")
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                submit(store, preflight, name, arguments),
                                ensure_ascii=False,
                            ),
                        }
                    ],
                    "isError": False,
                }
            elif method in {"resources/list", "prompts/list"}:
                result = {"resources" if method.startswith("resources") else "prompts": []}
            elif method == "ping":
                result = {}
            else:
                raise ResultToolError(f"unknown method: {method}")
            transport.write(stdout, {"jsonrpc": "2.0", "id": msg_id, "result": result})
        except (ResultToolError, ValueError) as exc:
            transport.write(
                stdout,
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
                        "isError": True,
                    },
                },
            )


if __name__ == "__main__":
    serve()
