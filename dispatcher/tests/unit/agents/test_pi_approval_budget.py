"""Human approval waiting does not consume Pi's execution budget."""

import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from test_pi_budget import budget_env
from test_pi_result_stop import responses_server, run_pi
from test_pi_turn_budget import pinned_pi as pinned_pi_fixture

pinned_pi = pinned_pi_fixture


@pytest.mark.parametrize("outcome", ["denied", "expired", "cancelled"])
def test_real_pi_survives_wait_longer_than_time_budget(pinned_pi, tmp_path, outcome):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.reply(
                {"external": True, "reason": "test approval"}
                if self.path.endswith("/classify")
                else {"id": "approval-test", "status": "pending"}
            )

        def do_GET(self):
            self.reply({"id": "approval-test", "status": outcome})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with responses_server(first_tool="bash") as (url, calls):
            events = run_pi(
                pinned_pi,
                tmp_path,
                url,
                extra_env={
                    **budget_env(tmp_path, seconds=2, turns=20),
                    "AGENT_DISPATCHER_APPROVAL_BASE_URL": f"http://127.0.0.1:{server.server_port}/approvals",
                    "AGENT_DISPATCHER_APPROVAL_TOKEN": "test-only",
                },
            )
        usage = json.loads((tmp_path / "budget.json").read_text())["usage"]
        assert usage["yield_reason"] is None
        assert usage["elapsed_seconds"] < 2
        assert len(calls) == 2  # Agent continues after the >3-second approval wait.
        states = [
            event["state"] for event in events if event["type"] == "dispatcher_budget"
        ]
        assert "approval_wait" in states and "approval_resume" in states
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_ten_minute_wait_and_overlapping_approvals_preserve_remaining_budget(tmp_path):
    budget = (
        Path(__file__).resolve().parents[3] / "src/agent_dispatcher/agents/pi/budget.ts"
    )
    script = tmp_path / "clock.mjs"
    script.write_text(
        """
import {performance} from 'node:perf_hooks';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {installBudget} from __BUDGET_MODULE__;
let now = 0, aborted = 0;
Object.defineProperty(performance, 'now', {value: () => now});
const timers = new Set();
globalThis.setTimeout = (fn, delay) => { const timer = {fn, due: now + delay, unref() {}}; timers.add(timer); return timer; };
globalThis.clearTimeout = timer => timers.delete(timer);
const advance = ms => { now += ms; for (const t of [...timers]) if (t.due <= now) { timers.delete(t); t.fn(); } };
const handlers = {};
const pi = {on(name, handler) {handlers[name] = handler;}};
const budget = installBudget(pi, () => false);
assert.equal(handlers.context, undefined, 'Budget accounting must not inject model messages');
handlers.before_agent_start({}, {abort() {aborted++;}});
advance(30000);
const first = budget.pauseForApproval();
const second = budget.pauseForApproval();
advance(600000);
assert.equal(aborted, 0);
first(); first(); // Idempotent and still paused for the overlapping request.
assert.equal(timers.size, 0);
second();
const usage = JSON.parse(readFileSync(process.env.AGENT_DISPATCHER_BUDGET_PATH)).usage;
assert.equal(usage.elapsed_seconds, 30);
advance(149000);
assert.equal(aborted, 0);
advance(1001);
assert.equal(aborted, 1);
assert.equal(JSON.parse(readFileSync(process.env.AGENT_DISPATCHER_BUDGET_PATH)).usage.yield_reason, 'time_budget');
""".replace("__BUDGET_MODULE__", json.dumps(budget.as_uri()))
    )
    import os

    env = {
        **os.environ,
        **budget_env(tmp_path, seconds=180, turns=20),
        "AGENT_DISPATCHER_RUN_ID": "test-run",
    }
    completed = subprocess.run(
        ["node", "--experimental-strip-types", str(script)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
