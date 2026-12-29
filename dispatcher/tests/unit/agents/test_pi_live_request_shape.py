"""Reproduce live probe request shape using only a deterministic loopback API."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.unit.agents.test_pi_budget import budget_env
from tests.unit.agents.test_pi_model_resume import stream_response
from tests.unit.agents.test_pi_result_stop import pi_cli as pi_cli_fixture
from tests.unit.agents.test_pi_result_stop import run_pi

# Register the shared fixture locally without an unused fixture import.
pi_cli = pi_cli_fixture


def test_live_deepseek_request_shape_passes_gateway_scalar_guards(pi_cli, tmp_path):
    requests = []
    model = "deepseek/deepseek-v4-flash"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            payload = stream_response("openai-completions", model, tool=False)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    tool = tmp_path / "record-result.ts"
    tool.write_text('''export default function(pi) { pi.registerTool({
name: "record_result", label: "Result", description: "Frozen result contract",
parameters: {type: "object", properties: {summary: {type: "string"}}, required: ["summary"]},
async execute() { throw new Error("This request-shape probe never calls a tool"); }
}); }''')
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        run_pi(pi_cli, tmp_path, f"http://127.0.0.1:{server.server_port}/v1", model=model,
               extensions=[tool], thinking="off", extra_env={
                   **budget_env(tmp_path, seconds=90, turns=1),
                   "PI_API": "openai-completions", "PI_REASONING": "false", "PI_MAX_TOKENS": "256",
               })
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert len(requests) == 1
    body = requests[0]
    scalar_names = ("temperature", "top_p", "n", "max_tokens", "max_completion_tokens")
    shape = {"model": body["model"], "message_roles": [message["role"] for message in body.get("messages", [])],
             "message_count": len(body.get("messages", [])),
             "tools": [tool["function"]["name"] for tool in body.get("tools", [])],
             "scalars": {key: {"type": type(body[key]).__name__, "value": body[key]} if key in body else {"type": "absent"}
                         for key in scalar_names}, "stream": body.get("stream")}
    print("SAFE_LOCAL_REQUEST_SHAPE=" + json.dumps(shape, sort_keys=True))
    assert isinstance(body["messages"], list) and body["messages"]
    assert isinstance(body["model"], str)
    assert "record_result" in shape["tools"]
    for key, high in (("temperature", 2), ("top_p", 1)):
        if key in body:
            assert type(body[key]) in (int, float) and 0 <= body[key] <= high
    for key in ("max_tokens", "n"):
        if key in body:
            assert type(body[key]) is int and body[key] >= 1
