"""Run-local human browser handoff: suspend the execute Promise, not the server."""

import json
import os
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from test_pi_budget import budget_env
from test_pi_result_stop import responses_server, run_pi
from test_pi_turn_budget import pinned_pi as pinned_pi_fixture

pinned_pi = pinned_pi_fixture
ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    "mode",
    [
        "handed_back",
        "submitted",
        "submitting",
        "heartbeat",
        "budget_overlap",
        "normal",
        "http_error",
        "business_error_409",
        "business_error_422",
        "business_error_unstructured",
        "business_error_structured",
        "retry",
        "timeout",
        "request_timeout",
        "body_timeout",
        "late_success",
        "clock_rewind",
        "encoded_id",
        *[
            f"initial:{cause}"
            for cause in [
                "http",
                "transport",
                "body",
                "json",
                "legacy",
                "cancelled",
                "expired",
                "discarded",
                "no_account",
                "unavailable",
                "pending",
                "submitting",
                "run",
                "attempt",
                "success",
            ]
        ],
        *[
            f"marker:{field}"
            for field in [
                "kind",
                "run",
                "attempt",
                "id",
                "deadline",
                "expired",
                "poll",
                "pending",
            ]
        ],
        *[
            f"fail:{cause}"
            for cause in [
                "401",
                "403",
                "404",
                "409",
                "cancelled",
                "expired",
                "discarded",
                "no_account",
                "unknown",
                "run",
                "attempt",
                "id",
                "deadline",
                "pending",
                "json",
                "403_broken_body",
            ]
        ],
        *[
            f"cancel:{cause}"
            for cause in ["sleep", "fetch", "body", "shutdown", "budget"]
        ],
    ],
)
def test_offline_human_login_probe(tmp_path, mode):
    node = shutil.which("node")
    if not node:
        pytest.skip("Existing Node.js >=22 required; do not download a runtime")
    completed = subprocess.run(
        [
            node,
            "--experimental-strip-types",
            str(ROOT / "tests/fixtures/pi-human-login-probe.ts"),
            mode,
        ],
        env={
            **os.environ,
            **budget_env(tmp_path, seconds=5, turns=20),
            "AGENT_DISPATCHER_RUN_ID": "run-1",
            "LIVE_MODULE": (
                ROOT / "src/agent_dispatcher/agents/pi/live-tools.ts"
            ).as_uri(),
            "BUDGET_MODULE": (
                ROOT / "src/agent_dispatcher/agents/pi/budget.ts"
            ).as_uri(),
        },
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    records = [
        json.loads(line)
        for line in completed.stdout.splitlines()
        if line.startswith("{")
    ]
    assert records[-1] == {"probe": mode, "ok": True}
    if mode in {
        "handed_back",
        "submitted",
        "submitting",
        "heartbeat",
        "budget_overlap",
    }:
        states = [r["state"] for r in records if r.get("type") == "dispatcher_budget"]
        assert states.count("human_wait") == states.count("human_resume") == 1
        if mode == "budget_overlap":
            assert states.count("approval_wait") == states.count("approval_resume") == 1
    pulses = [r for r in records if r.get("type") == "dispatcher_human_wait"]
    assert all(set(r) == {"type", "state", "request_id", "attempt"} for r in pulses)
    assert "worker-secret" not in completed.stdout
    assert "DO-NOT-FORWARD" not in completed.stdout
    if mode == "heartbeat":
        # Waiting >30s with 10s liveness pulses cannot trip the minimum idle
        # watchdog. Exactly five starts/pulses and one resume; no leaked timer.
        assert [r["state"] for r in pulses] == ["waiting"] * 5 + ["resumed"]
    if mode.startswith("fail:") or mode.startswith("cancel:") or mode == "timeout":
        assert pulses[0]["state"] == "waiting"
        assert pulses[-1]["state"] == "stopped"


def real_handoff(
    pi_cli, tmp_path, *, outcome="handed_back", control_kind=None, initial_replay=False
):
    """A native multi-tool turn cannot prepare/execute siblings or ask the model."""
    expires_at = time.time() + 60
    login_tool = "browser_login" if initial_replay else "human_login"
    polls = []
    model_calls = []
    marker = {
        "kind": "human_login",
        "request_id": "lreq-real",
        "run_id": "run-1",
        "attempt": 1,
        "expires_at": expires_at,
        "poll_after_seconds": 2,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, body, status=200):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            assert self.headers["Authorization"] == "Bearer test-only-worker"
            self.rfile.read(int(self.headers["Content-Length"]))
            if self.path == "/control/ack":
                return self.reply({"acknowledged": True})
            assert self.path == "/tools"
            if initial_replay:
                if isinstance(outcome, int):
                    return self.reply({"sensitive": "DO-NOT-FORWARD"}, outcome)
                return self.reply(
                    {
                        "request_id": "lreq-real",
                        "run_id": "run-1",
                        "attempt": 1,
                        "status": outcome,
                        "pending": False,
                        "expires_at": expires_at,
                        "sensitive": "DO-NOT-FORWARD",
                    }
                )
            self.reply(
                {
                    "pending": True,
                    "sensitive": "DO-NOT-FORWARD",
                    "_dispatcher_wait": marker,
                }
            )

        def do_GET(self):
            assert self.headers["Authorization"] == "Bearer test-only-worker"
            if self.path == "/control?attempt=1":
                return self.reply(
                    {"id": "control-wait", "attempt": 1, "kind": control_kind}
                    if control_kind
                    else {}
                )
            assert self.path == "/tool-waits/lreq-real?attempt=1"
            polls.append(len(model_calls))
            if len(polls) > 1 and isinstance(outcome, int):
                return self.reply({"sensitive": "DO-NOT-FORWARD"}, outcome)
            self.reply(
                {
                    "request_id": "lreq-real",
                    "run_id": "run-1",
                    "attempt": 1,
                    "expires_at": expires_at,
                    "status": "pending" if len(polls) == 1 else outcome,
                    "pending": len(polls) == 1,
                    "sensitive": "DO-NOT-FORWARD",
                }
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with responses_server(
            first_tool=login_tool,
            first_arguments={"action": "request_credential"}
            if initial_replay
            else None,
            sibling=True,
            sibling_tool="bash",
            sibling_arguments={"command": "printf executed > sibling-executed"},
        ) as (url, calls):
            model_calls = calls
            events = run_pi(
                pi_cli,
                tmp_path,
                url,
                extra_env={
                    **budget_env(tmp_path, seconds=2, turns=20),
                    "AGENT_DISPATCHER_WORKER_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                    "AGENT_DISPATCHER_WORKER_TOKEN": "test-only-worker",
                    "AGENT_DISPATCHER_LIVE_TOOLS": json.dumps(
                        [
                            {
                                "name": login_tool,
                                "description": "Human browser control",
                                "input_schema": {
                                    "type": "object",
                                    "properties": {
                                        "summary": {"type": "string"},
                                        "action": {"type": "string"},
                                    },
                                },
                            }
                        ]
                    ),
                },
            )
        assert polls == ([] if initial_replay else [1, 1]), (
            "No new model request while the human owns the browser"
        )
        assert len(calls) == (1 if control_kind else 2)
        if not control_kind:
            result_input = json.dumps(calls[1]["input"])
            if outcome == "handed_back":
                assert "Continue verify" in result_input
            else:
                assert "Human login" in result_input
                assert "remaining tools in this batch are blocked" in result_input
                assert "Continue verify" not in result_input
            assert "DO-NOT-FORWARD" not in result_input
            assert "_dispatcher_wait" not in result_input
        assert (tmp_path / "sibling-executed").exists() == (outcome == "handed_back")
        sibling_end = next(
            e
            for e in events
            if e.get("type") == "tool_execution_end" and e.get("toolName") == "bash"
        )
        assert bool(sibling_end.get("isError")) == (outcome != "handed_back")
        login_end = next(
            i
            for i, e in enumerate(events)
            if e.get("type") == "tool_execution_end" and e.get("toolName") == login_tool
        )
        sibling_start = next(
            i
            for i, e in enumerate(events)
            if e.get("type") == "tool_execution_start" and e.get("toolName") == "bash"
        )
        assert sibling_start > login_end, (
            "Live-tool batch must be sequential, not merely hook-gated"
        )
        sessions = list((tmp_path / "pi-agent/sessions").rglob("*.jsonl"))
        assert len(sessions) == 1, "The original Pi session is kept, not restarted"
        states = [e["state"] for e in events if e.get("type") == "dispatcher_budget"]
        assert (
            states.count("human_wait")
            == states.count("human_resume")
            == (0 if initial_replay else 1)
        )
        usage = json.loads((tmp_path / "budget.json").read_text())["usage"]
        expected_reason = f"planner_{control_kind}" if control_kind else None
        assert usage["yield_reason"] == expected_reason
        assert usage["elapsed_seconds"] < 2
        assert usage["turns_completed"] == (1 if control_kind else 2)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_pinned_pi_human_handoff_native_model_and_batch_barrier(pinned_pi, tmp_path):
    real_handoff(pinned_pi, tmp_path)


def test_installed_pi_human_handoff_native_model_and_batch_barrier(tmp_path):
    pi_cli = shutil.which("pi")
    if not pi_cli:
        pytest.skip("Existing local Pi required; do not install or download")
    real_handoff(pi_cli, tmp_path)


@pytest.mark.parametrize("outcome", ["cancelled", "expired", 403, 409])
def test_pinned_pi_failed_handoff_blocks_stale_builtin_sibling(
    pinned_pi, tmp_path, outcome
):
    real_handoff(pinned_pi, tmp_path, outcome=outcome)


@pytest.mark.parametrize("kind", ["stop", "checkpoint"])
def test_pinned_pi_wait_failure_preserves_planner_control_cause(
    pinned_pi, tmp_path, kind
):
    real_handoff(pinned_pi, tmp_path, outcome=409, control_kind=kind)


@pytest.mark.parametrize("outcome", [409, "cancelled", "expired", "handed_back"])
def test_pinned_pi_initial_credential_replay_gates_builtin_sibling(
    pinned_pi, tmp_path, outcome
):
    real_handoff(pinned_pi, tmp_path, outcome=outcome, initial_replay=True)
