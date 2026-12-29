"""The sandbox result tool asks before recording; anything but a repairable
rejection records exactly as before."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path

import pytest

from agent_dispatcher.sandbox_tools.result.server import (
    LocalResultStore,
    ResultPreflight,
    ResultToolError,
    submit,
)

REPAIRABLE = {
    "checked": True,
    "accepted": False,
    "repairable": True,
    "message": "save the review result before finishing, or save a checkpoint",
}


@contextmanager
def dispatcher(reply, *, delay=0.0):
    """A stub Dispatcher runtime API; `reply` is (status, body) or a callable."""
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append(
                {"path": self.path, "auth": self.headers["Authorization"], "body": body}
            )
            time.sleep(delay)
            status, payload = reply(len(calls)) if callable(reply) else reply
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1/runtime/runs/run-1", calls
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def make(tmp_path, base, **kwargs):
    result = tmp_path / "result.json"
    store = LocalResultStore("run-1", str(result))
    preflight = ResultPreflight(
        base, "worker-token", 1, tmp_path / "result.json.preflight", **kwargs
    )
    return store, preflight, result


def test_accepted_preflight_records_and_says_stop(tmp_path):
    reply = (
        200,
        {"checked": True, "accepted": True, "repairable": False, "message": ""},
    )
    with dispatcher(reply) as (base, calls):
        store, preflight, result = make(tmp_path, base)
        ack = submit(store, preflight, "finish_intent", {"summary": "done"})
    assert ack == {
        "accepted": True,
        "run_id": "run-1",
        "message": "Result recorded. Stop the task now.",
    }
    assert json.loads(result.read_text()) == {
        "tool_name": "finish_intent",
        "arguments": {"summary": "done"},
    }
    assert calls == [
        {
            "path": "/v1/runtime/runs/run-1/result-preflight",
            "auth": "Bearer worker-token",
            "body": {
                "attempt": 1,
                "tool_name": "finish_intent",
                "arguments": {"summary": "done"},
            },
        }
    ]


def test_repairable_rejection_returns_reason_and_records_nothing(tmp_path):
    accepted = (
        200,
        {"checked": True, "accepted": True, "repairable": False, "message": ""},
    )
    with dispatcher(lambda n: (200, REPAIRABLE) if n == 1 else accepted) as (base, _):
        store, preflight, result = make(tmp_path, base)
        with pytest.raises(ResultToolError) as rejected:
            submit(store, preflight, "finish_intent", {"summary": "early"})
        assert not result.exists()
        assert REPAIRABLE["message"] in str(rejected.value)
        assert "Nothing was recorded" in str(rejected.value)
        assert "call finish_intent again" in str(rejected.value)
        assert "1 of 5" in str(rejected.value)
        # Same attempt, corrected call: now it is recorded.
        ack = submit(store, preflight, "save_checkpoint", {"summary": "fixed"})
    assert ack["accepted"] is True
    assert json.loads(result.read_text())["tool_name"] == "save_checkpoint"


def test_unrepairable_rejection_keeps_existing_failure_path(tmp_path):
    reply = (200, {**REPAIRABLE, "repairable": False, "message": "run is closed"})
    with dispatcher(reply) as (base, _):
        store, preflight, result = make(tmp_path, base)
        ack = submit(store, preflight, "finish_intent", {"summary": "done"})
    # Recorded and stopped as before; the durable callback rejects and fails it.
    assert ack["accepted"] is True
    assert result.exists()


@pytest.mark.parametrize(
    "reply",
    [
        (404, {"detail": "Not Found"}),  # an older Dispatcher
        (409, {"detail": "attempt capability is expired or revoked"}),
        (500, {}),
        (200, {"checked": False}),  # business owner unavailable or too old
        (200, ["not", "a", "verdict"]),
        (200, {**REPAIRABLE, "message": 7}),
    ],
)
def test_unusable_preflight_answers_fall_back_to_recording(tmp_path, reply):
    with dispatcher(reply) as (base, calls):
        store, preflight, result = make(tmp_path, base)
        ack = submit(store, preflight, "finish_intent", {"summary": "done"})
    assert len(calls) == 1
    assert ack["accepted"] is True and result.exists()


def test_unreachable_dispatcher_falls_back_to_recording(tmp_path):
    with dispatcher((200, REPAIRABLE)) as (base, _):
        pass  # Closed: nothing listens on this port any more.
    store, preflight, result = make(tmp_path, base)
    assert submit(store, preflight, "finish_intent", {"summary": "done"})["accepted"]
    assert result.exists()


def test_slow_dispatcher_times_out_and_records(tmp_path):
    with dispatcher((200, REPAIRABLE), delay=1.0) as (base, _):
        store, preflight, result = make(tmp_path, base, timeout=0.2)
        started = time.monotonic()
        ack = submit(store, preflight, "finish_intent", {"summary": "done"})
        assert time.monotonic() - started < 0.9
    assert ack["accepted"] is True and result.exists()


def test_repairable_rejections_are_capped_per_attempt(tmp_path):
    with dispatcher((200, REPAIRABLE)) as (base, calls):
        store, preflight, result = make(tmp_path, base, limit=3)
        for number in range(1, 4):
            with pytest.raises(ResultToolError, match=f"{number} of 3"):
                submit(store, preflight, "finish_intent", {"n": number})
        # A restarted result server in the same attempt keeps the count.
        _, again, _ = make(tmp_path, base, limit=3)
        ack = submit(store, again, "finish_intent", {"n": 4})
    assert len(calls) == 3  # Past the cap the check is no longer asked.
    assert ack["accepted"] is True
    assert json.loads(result.read_text())["arguments"] == {"n": 4}


def test_recorded_result_is_final_without_asking_again(tmp_path):
    with dispatcher((200, REPAIRABLE)) as (base, calls):
        store, preflight, _ = make(tmp_path, base)
        store.accept("finish_intent", {"summary": "done"})
        assert submit(store, preflight, "finish_intent", {"summary": "done"})[
            "accepted"
        ]
        with pytest.raises(ResultToolError, match="different result"):
            submit(store, preflight, "finish_intent", {"summary": "other"})
    assert calls == []


def test_without_attempt_capability_results_are_recorded_unchecked(tmp_path):
    result = str(tmp_path / "result.json")
    assert ResultPreflight.from_env({}, result) is None
    assert (
        ResultPreflight.from_env(
            {
                "AGENT_DISPATCHER_WORKER_BASE_URL": "http://x",
                "AGENT_DISPATCHER_ATTEMPT": "1",
            },
            result,
        )
        is None
    )
    preflight = ResultPreflight.from_env(
        {
            "AGENT_DISPATCHER_WORKER_BASE_URL": "http://dispatcher/v1/runtime/runs/r%2F1/",
            "AGENT_DISPATCHER_WORKER_TOKEN": "token",
            "AGENT_DISPATCHER_ATTEMPT": "2",
        },
        result,
    )
    assert preflight.url == "http://dispatcher/v1/runtime/runs/r%2F1/result-preflight"
    assert preflight.attempt == 2
    assert preflight.counter_path == Path(result + ".preflight")
    store = LocalResultStore("run-1", result)
    assert submit(store, None, "finish_intent", {"a": 1})["accepted"] is True


def test_stdio_server_returns_repairable_rejection_as_tool_error(tmp_path):
    """The real MCP process: the reason is an isError result, then a fix succeeds."""
    tools = tmp_path / "tools.json"
    tools.write_text(
        json.dumps(
            [
                {"name": "finish_intent", "inputSchema": {"type": "object"}},
                {"name": "save_checkpoint", "inputSchema": {"type": "object"}},
            ]
        )
    )
    result = tmp_path / "result.json"
    source = resources.files("agent_dispatcher.sandbox_tools.result").joinpath(
        "server.py"
    )
    accepted = (
        200,
        {"checked": True, "accepted": True, "repairable": False, "message": ""},
    )

    def call(number, name):
        return {
            "jsonrpc": "2.0",
            "id": number,
            "method": "tools/call",
            "params": {"name": name, "arguments": {"summary": name}},
        }

    with dispatcher(lambda n: (200, REPAIRABLE) if n == 1 else accepted) as (base, _):
        process = subprocess.run(
            [sys.executable, "-I", str(source)],
            input="\n".join(
                json.dumps(m)
                for m in (call(1, "finish_intent"), call(2, "save_checkpoint"))
            )
            + "\n",
            capture_output=True,
            text=True,
            timeout=30,
            env={
                "PATH": os.environ.get("PATH", ""),
                "AGENT_DISPATCHER_RUN_ID": "run-1",
                "AGENT_DISPATCHER_RESULT_TOOLS_PATH": str(tools),
                "AGENT_DISPATCHER_RESULT_PATH": str(result),
                "AGENT_DISPATCHER_WORKER_BASE_URL": base,
                "AGENT_DISPATCHER_WORKER_TOKEN": "worker-token",
                "AGENT_DISPATCHER_ATTEMPT": "1",
            },
        )
    replies = [json.loads(line)["result"] for line in process.stdout.splitlines()]
    assert replies[0]["isError"] is True
    assert REPAIRABLE["message"] in replies[0]["content"][0]["text"]
    assert replies[1]["isError"] is False
    assert json.loads(replies[1]["content"][0]["text"])["accepted"] is True
    assert json.loads(result.read_text())["tool_name"] == "save_checkpoint"
