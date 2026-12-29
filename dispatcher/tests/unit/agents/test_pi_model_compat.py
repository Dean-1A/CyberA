"""Real pinned Pi serialization against a loopback Chat Completions gateway."""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.unit.agents.test_pi_model_resume import OBSERVATION, stream_response
from tests.unit.agents.test_pi_model_resume import pinned_pi as pinned_pi
from tests.unit.agents.test_pi_result_stop import run_pi


@contextmanager
def role_gateway(api="openai-completions"):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append(body)
            unsupported = body["model"] == "kivy-deepseek-v4_1-flash" and any(
                message["role"] == "developer" for message in body["messages"]
            )
            if unsupported:
                payload = json.dumps(
                    {"error": {"message": "developer role is not supported"}}
                ).encode()
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
            else:
                payload = stream_response(api, body["model"], tool=len(requests) == 1)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize(
    "model,expected_role",
    [("kivy-deepseek-v4_1-flash", "system"), ("test-model", "developer")],
)
@pytest.mark.parametrize("thinking", ["off", "high"])
def test_chat_role_compatibility_preserves_tool_roundtrip(
    pinned_pi, tmp_path, model, expected_role, thinking
):
    with role_gateway() as (url, requests):
        run_pi(
            pinned_pi,
            tmp_path,
            url,
            model=model,
            thinking=thinking,
            extra_env={"PI_API": "openai-completions"},
        )
    assert len(requests) == 2
    for body in requests:
        assert body["messages"][0]["role"] == expected_role
        assert body["stream"] is True
        assert body["tools"]
        expected_effort = (
            "high"
            if thinking == "high"
            else ("none" if model == "test-model" else None)
        )
        assert body.get("reasoning_effort") == expected_effort
    assert any(
        message["role"] == "tool" and OBSERVATION in message["content"]
        for message in requests[1]["messages"]
    )
    assert (tmp_path / "side-effects.txt").read_text() == "once\n"


@pytest.mark.parametrize(
    "api,model,thinking,expected",
    [
        (
            "openai-completions",
            "glm-5.3",
            "max",
            {
                "thinking": {"type": "enabled", "clear_thinking": False},
                "reasoning_effort": "max",
            },
        ),
        ("openai-completions", "glm-5.3", "low", {"reasoning_effort": "low"}),
        ("openai-completions", "glm-5.2", "high", {"reasoning_effort": "high"}),
        ("openai-completions", "glm-5", "off", {"thinking": {"type": "disabled"}}),
        (
            "openai-completions",
            "glm-5",
            "high",
            {"thinking": {"type": "enabled", "clear_thinking": False}},
        ),
        ("openai-completions", "qwen3.8-max", "off", {"enable_thinking": False}),
        ("openai-completions", "qwen3.8-max", "high", {"enable_thinking": True}),
        (
            "openai-completions",
            "deepseek-flash",
            "max",
            {"thinking": {"type": "enabled"}, "reasoning_effort": "max"},
        ),
        ("openai-completions", "kimi-k3", "max", {"reasoning_effort": "max"}),
        ("openai-responses", "gpt-6.1-sol", "max", {"reasoning": {"effort": "max"}}),
        ("openai-responses", "gpt-5.4", "xhigh", {"reasoning": {"effort": "xhigh"}}),
        (
            "anthropic-messages",
            "glm-5.3",
            "high",
            {"thinking": {"type": "enabled", "budget_tokens": 16384}},
        ),
    ],
)
def test_provider_effort_reaches_real_pi_wire(
    pinned_pi, tmp_path, api, model, thinking, expected
):
    with role_gateway(api) as (url, requests):
        run_pi(
            pinned_pi,
            tmp_path,
            url,
            model=model,
            thinking=thinking,
            extra_env={"PI_API": api},
        )
    assert len(requests) == 2
    for body in requests:
        for field, value in expected.items():
            if isinstance(value, dict):
                assert body[field].items() >= value.items()
            else:
                assert body[field] == value
        if model in {"glm-5", "qwen3.8-max"}:
            assert "reasoning_effort" not in body
        assert body["model"] == model
