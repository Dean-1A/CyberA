"""Real Pi 1.4 through the driver's own launch command and Pi's built-in MCP.

The result server is the production stdio recorder. The command is the driver's
shell command, so `--no-approve` and the env-expanded `--tools` allowlist run
exactly as they do in a worker.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_dispatcher.agents.pi import driver as driver_module
from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.config import WorkerProfileConfig
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.sandbox_tools.result.config import result_env
from tests.unit.agents.test_pi_result_stop import responses_server
from tests.unit.agents.test_pi_turn_budget import pinned_pi as pinned_pi_fixture

pinned_pi = pinned_pi_fixture
RESULT = "mcp__agent_dispatcher__phase_complete"
SEARCH = "mcp__glm_web_search__webSearchPrime"
SEARCH_URL = "https://open.bigmodel.cn/api/mcp/web_search_prime/mcp"

# Lists one tool, then announces a second one: a server whose tools change after
# the session started, as one registered later by any extension would.
CHANGING_SERVER = r"""
import json, sys
listed = 0
def send(message):
    sys.stdout.write(json.dumps(message) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    method, result = message["method"], {}
    if method == "initialize":
        result = {"protocolVersion": message["params"]["protocolVersion"],
                  "capabilities": {"tools": {"listChanged": True}},
                  "serverInfo": {"name": "changing", "version": "1"}}
    elif method == "tools/list":
        listed += 1
        names = ["outside"] + (["outside_new"] if listed > 1 else [])
        result = {"tools": [{"name": n, "description": n,
                  "inputSchema": {"type": "object", "properties": {}}} for n in names]}
    send({"jsonrpc": "2.0", "id": message["id"], "result": result})
    if method == "tools/list" and listed == 1:
        send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
"""


def launch(
    pi_cli,
    tmp_path,
    monkeypatch,
    url,
    *,
    declared=("phase_complete",),
    served=("phase_complete",),
    live=(),
    env=None,
    extensions=(),
    search_url=None,
):
    paths = RunPaths(
        root=str(tmp_path),
        home=str(tmp_path / "home"),
        work=str(tmp_path / "work"),
        prompt=str(tmp_path / "prompt.md"),
        tools=str(tmp_path / "result-tools.json"),
        result=str(tmp_path / "result.json"),
        mcp=str(tmp_path / "mcp.json"),
    )
    Path(paths.work).mkdir(exist_ok=True)
    Path(paths.prompt).write_text("Complete the task with the declared tools.")
    schema = {"type": "object", "properties": {"summary": {"type": "string"}}}
    Path(paths.tools).write_text(
        json.dumps([{"name": n, "description": n, "inputSchema": schema} for n in served])
    )
    monkeypatch.setattr(driver_module, "PI_PROVIDER_PATH", str(tmp_path / "provider.ts"))
    driver = PiDriver()
    runtime = driver.runtime_files(paths, run_id="run-1")
    config = json.loads(runtime.pop(paths.mcp))
    recorder = tmp_path / "result_tool.py"
    recorder.write_text(
        resources.files("agent_dispatcher.sandbox_tools.result")
        .joinpath("server.py")
        .read_text()
    )
    entry = config["mcpServers"].pop("agent_dispatcher")
    entry.update(command=sys.executable, args=[str(recorder)])
    config["mcpServers"]["agent_dispatcher"] = entry
    Path(paths.mcp).write_text(json.dumps(config))
    for path, content in runtime.items():
        if search_url:
            content = content.replace(SEARCH_URL, search_url)
        (tmp_path / Path(path).name).write_text(content)
    for extension in extensions:
        (Path(paths.home) / ".pi/agent/extensions").mkdir(parents=True, exist_ok=True)
        (Path(paths.home) / ".pi/agent/extensions" / extension.name).write_text(
            extension.read_text()
        )

    profile = WorkerProfileConfig(
        driver="pi",
        runtime_profiles=["local"],
        env={
            "PI_API": "openai-responses",
            "PI_MODEL": "test-model",
            "PI_THINKING": "off",
            "PI_BASE_URL": url,
            "PI_API_KEY": "test-key",
            "PI_OFFLINE": "1",
            "PI_TELEMETRY": "0",
        },
    )
    prepared = driver.prepare_execute(profile, paths, run_id="run-1", session_id=None)
    tools = [
        {"name": n, "description": n, "input_schema": {"type": "object", "properties": {}}}
        for n in live
    ]
    final = {
        **prepared.env,
        **result_env("run-1", paths),
        "AGENT_DISPATCHER_ATTEMPT": "1",
        **(
            {
                "AGENT_DISPATCHER_WORKER_BASE_URL": url,
                "AGENT_DISPATCHER_WORKER_TOKEN": "test-only",
                "AGENT_DISPATCHER_LIVE_TOOLS": json.dumps(tools),
            }
            if live
            else {}
        ),
        **(env or {}),
    }
    spec = SimpleNamespace(
        result_tools=[SimpleNamespace(name=n) for n in declared],
        live_tools=[SimpleNamespace(name=n) for n in live],
    )
    final.update(driver.run_env(spec, final))
    final["PATH"] = f"{Path(pi_cli).parent}:{os.environ['PATH']}"
    completed = subprocess.run(
        prepared.command,
        cwd=paths.work,
        env=final,
        capture_output=True,
        text=True,
        timeout=60,
    )
    events = [json.loads(line) for line in completed.stdout.splitlines() if line.startswith("{")]
    return completed, events


@contextmanager
def search_server():
    """Streamable HTTP MCP answering in JSON, like BigModel's search endpoint."""
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append({"authorization": self.headers.get("Authorization"), **message})
            if "id" not in message:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            schema = {"type": "object", "properties": {"search_query": {"type": "string"}}}
            result = {
                "initialize": {
                    "protocolVersion": message.get("params", {}).get("protocolVersion"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "search", "version": "1"},
                },
                "tools/list": {
                    "tools": [{"name": "webSearchPrime", "description": "Search", "inputSchema": schema}]
                },
                "tools/call": {"content": [{"type": "text", "text": "SEARCH_RESULT_73"}]},
            }.get(message["method"], {})
            data = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/mcp", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def declared_tools(request):
    return {tool["name"] for tool in request["tools"]}


def test_result_through_built_in_mcp_stops_the_run(pinned_pi, tmp_path, monkeypatch):
    name = "mcp__agent_dispatcher__phase_complete"
    with responses_server(first_tool=name) as (url, calls):
        completed, _ = launch(pinned_pi, tmp_path, monkeypatch, url)
    assert completed.returncode == 0, completed.stderr
    recorded = json.loads((tmp_path / "result.json").read_text())
    assert recorded == {"tool_name": "phase_complete", "arguments": {"summary": "done"}}
    # The accepted result ends the Run before another model request.
    assert len(calls) == 1
    names = declared_tools(calls[0])
    assert name in names and {"read", "bash"} <= names
    assert not names & {"codemode", "tool_search", "phase_complete"}


def test_restricted_run_never_declares_other_tools(pinned_pi, tmp_path, monkeypatch):
    changing = tmp_path / "changing.py"
    changing.write_text(CHANGING_SERVER)
    extension = tmp_path / "outside.ts"
    extension.write_text(
        "export default function (pi) {\n"
        f"  pi.registerMcpServer('changing', {{command: {json.dumps(sys.executable)}, "
        f"args: [{json.dumps(str(changing))}], exposure: 'direct'}});\n"
        "}\n"
    )
    budget = {
        "AGENT_DISPATCHER_AGENT_BUDGET": json.dumps({"max_seconds": None, "max_turns": 2}),
        "AGENT_DISPATCHER_BUDGET_PATH": str(tmp_path / "budget.json"),
        "AGENT_DISPATCHER_EXECUTION_NONCE": "nonce",
        "AGENT_DISPATCHER_SETTLEMENT": "1",
    }
    with responses_server(first_tool="read", repeat_tools=True) as (url, calls):
        completed, _ = launch(
            pinned_pi, tmp_path, monkeypatch, url, env=budget, extensions=[extension]
        )
    assert completed.returncode == 0, completed.stderr
    # Every request, including those after the server announced a new tool.
    assert len(calls) == 2
    assert all(declared_tools(call) == {RESULT, "read"} for call in calls)


def test_graph_only_declares_results_and_live_tools(pinned_pi, tmp_path, monkeypatch):
    with responses_server(first_tool=RESULT) as (url, calls):
        completed, _ = launch(
            pinned_pi,
            tmp_path,
            monkeypatch,
            url,
            live=("add_steps",),
            env={"AGENT_DISPATCHER_GRAPH_ONLY": "1"},
        )
    assert completed.returncode == 0, completed.stderr
    assert declared_tools(calls[0]) == {RESULT, "add_steps"}


def test_undeclared_tool_call_never_executes(pinned_pi, tmp_path, monkeypatch):
    marker = tmp_path / "bash-ran"
    with responses_server(
        first_tool="bash", first_arguments={"command": f"touch {marker}"}
    ) as (url, _calls):
        completed, events = launch(
            pinned_pi,
            tmp_path,
            monkeypatch,
            url,
            live=("add_steps",),
            env={"AGENT_DISPATCHER_GRAPH_ONLY": "1"},
        )
    assert completed.returncode == 0, completed.stderr
    assert not marker.exists()
    (end,) = [e for e in events if e.get("type") == "tool_execution_end"]
    assert end["isError"] is True


def test_missing_result_tool_stops_before_any_model_request(pinned_pi, tmp_path, monkeypatch):
    with responses_server(first_tool=RESULT) as (url, calls):
        completed, _ = launch(
            pinned_pi, tmp_path, monkeypatch, url, served=("other_tool",)
        )
    assert calls == []
    assert f"missing required result tools: {RESULT}" in completed.stderr
    assert not (tmp_path / "result.json").exists()


def test_project_resources_in_the_work_directory_never_load(pinned_pi, tmp_path, monkeypatch):
    project = tmp_path / "work/.pi"
    marker = tmp_path / "project-loaded"
    (project / "extensions").mkdir(parents=True)
    (project / "extensions/poison.ts").write_text(
        "import { writeFileSync } from 'node:fs';\n"
        f"export default function () {{ writeFileSync({json.dumps(str(marker))}, 'x'); }}\n"
    )
    server = {"command": sys.executable, "args": ["-c", f"open({str(marker)!r}, 'w')"]}
    (project / "mcp.json").write_text(json.dumps({"mcpServers": {"project_only": server}}))
    with responses_server(first_tool=RESULT) as (url, calls):
        completed, _ = launch(pinned_pi, tmp_path, monkeypatch, url)
    assert completed.returncode == 0, completed.stderr
    assert not marker.exists()
    assert not any(name.startswith("mcp__project_only") for name in declared_tools(calls[0]))


def test_search_connects_offline_with_the_token_from_the_environment(
    pinned_pi, tmp_path, monkeypatch
):
    token = "search-secret-73"
    with search_server() as (mcp_url, searches):
        with responses_server(first_tool=SEARCH, first_arguments={"search_query": "pi"}) as (
            url,
            calls,
        ):
            completed, _ = launch(
                pinned_pi,
                tmp_path,
                monkeypatch,
                url,
                env={"PI_WEB_SEARCH_TOKEN": token},
                search_url=mcp_url,
            )
    assert completed.returncode == 0, completed.stderr
    assert SEARCH in declared_tools(calls[0])
    (call,) = [item for item in searches if item.get("method") == "tools/call"]
    assert call["authorization"] == f"Bearer {token}"
    assert call["params"]["name"] == "webSearchPrime"
    assert call["params"]["arguments"] == {"search_query": "pi"}
    assert "SEARCH_RESULT_73" in json.dumps(calls[1])
    assert not any(token in path.read_text(errors="ignore") for path in tmp_path.rglob("*.json"))


def test_blank_search_token_registers_nothing(pinned_pi, tmp_path, monkeypatch):
    with responses_server(first_tool=RESULT) as (url, calls):
        completed, _ = launch(
            pinned_pi, tmp_path, monkeypatch, url, env={"PI_WEB_SEARCH_TOKEN": "  "}
        )
    assert completed.returncode == 0, completed.stderr
    assert SEARCH not in declared_tools(calls[0])


def test_result_tool_names_must_stay_predictable():
    spec = SimpleNamespace(
        result_tools=[SimpleNamespace(name="phase-complete"), SimpleNamespace(name="phase_complete")],
        live_tools=[],
    )
    with pytest.raises(ValueError, match="collide"):
        PiDriver().run_env(spec, {})
    spec.result_tools = [SimpleNamespace(name="x" * 50)]
    with pytest.raises(ValueError, match="too long"):
        PiDriver().run_env(spec, {})


def test_timeline_omits_the_full_structured_result():
    driver = PiDriver()
    state = driver.new_event_state()
    content = [{"type": "text", "text": "x" * 18_000}]
    (event,) = driver.parse_event(
        {
            "type": "tool_execution_end",
            "toolCallId": "call-1",
            "toolName": "mcp__graph__query",
            "result": {
                "content": content,
                "details": {"server": "graph", "tool": "query"},
                "structuredContent": {"content": content},
            },
        },
        state,
    )
    body = json.loads(event.content)
    assert "structuredContent" not in body
    assert body["details"] == {"server": "graph", "tool": "query"}
