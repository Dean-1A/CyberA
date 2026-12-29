"""Real pinned Pi with local model/control stubs, including lost acknowledgements."""

import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_pi_budget import budget_env
from test_pi_result_stop import responses_server, run_pi
from test_pi_turn_budget import pinned_pi as pinned_pi_fixture

pinned_pi = pinned_pi_fixture


@contextmanager
def control_server(kind, *, fail_ack=False, delay=0):
    state = {"polls": 0, "acks": 0, "applied": False}
    command = {
        "id": "control-1",
        "kind": kind,
        "message": "use the other endpoint",
        "attempt": 1,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            assert self.headers["Authorization"] == "Bearer worker-token"
            state["polls"] += 1
            time.sleep(delay)
            self.respond(200, {} if state["applied"] else command)

        def do_POST(self):
            assert self.path == "/control/ack"
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert body == {"attempt": 1, "control_id": command["id"]}
            state["acks"] += 1
            if fail_ack and state["acks"] == 1:
                return self.respond(503, {})
            state["applied"] = True
            self.respond(200, {"acknowledged": True})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield (
            {
                "AGENT_DISPATCHER_WORKER_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                "AGENT_DISPATCHER_WORKER_TOKEN": "worker-token",
            },
            state,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize(
    "kind,reason", [("stop", "planner_stop"), ("checkpoint", "planner_checkpoint")]
)
def test_control_yield_survives_shutdown_with_real_usage(
    pinned_pi, tmp_path, kind, reason
):
    with (
        control_server(kind) as (control_env, state),
        responses_server(first_tool="probe", repeat_tools=True) as (url, calls),
    ):
        events = run_pi(
            pinned_pi,
            tmp_path,
            url,
            extra_env={**budget_env(tmp_path, turns=100, seconds=10), **control_env},
        )
    usage = json.loads((tmp_path / "budget.json").read_text())["usage"]
    assert usage["yield_reason"] == reason
    assert usage["turns_completed"] == 1
    assert usage["elapsed_seconds"] > 0
    assert len(calls) == 1
    assert state["applied"]
    assert any(
        e["type"] == "dispatcher_budget" and e["usage"]["yield_reason"] == reason
        for e in events
    )


def test_lost_ack_replays_without_duplicate_steering(pinned_pi, tmp_path):
    with (
        control_server("steer", fail_ack=True) as (control_env, state),
        responses_server(first_tool="probe", repeat_tools=True) as (url, calls),
    ):
        events = run_pi(
            pinned_pi,
            tmp_path,
            url,
            extra_env={**budget_env(tmp_path, turns=3), **control_env},
        )
    assert state["acks"] == 2 and state["applied"]
    applied = [
        e
        for e in events
        if e["type"] == "dispatcher_control" and e["state"] == "applied"
    ]
    assert len(applied) == 1
    assert applied[0]["control_id"] == "control-1"
    assert applied[0]["message"] == "use the other endpoint"
    assert applied[0]["prompt"] == (
        "规划器实时指引（请结合当前进展调整策略或及时止损）：use the other endpoint"
    )
    injected = [
        item for call in calls for item in call.get("input", [])
        if item.get("role") == "user" and applied[0]["prompt"] in json.dumps(item, ensure_ascii=False)
    ]
    assert injected
    assert len(calls) == 3


def test_time_budget_wins_over_late_control_response(pinned_pi, tmp_path):
    with (
        control_server("stop", delay=1.2) as (control_env, state),
        responses_server(first_tool="probe", repeat_tools=True) as (url, _),
    ):
        events = run_pi(
            pinned_pi,
            tmp_path,
            url,
            extra_env={**budget_env(tmp_path, seconds=1), **control_env},
        )
    usage = json.loads((tmp_path / "budget.json").read_text())["usage"]
    assert usage["yield_reason"] == "time_budget"
    assert state["acks"] == 0
    assert not any(e["type"] == "dispatcher_control" for e in events)
