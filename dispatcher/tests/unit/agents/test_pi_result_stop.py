"""Real Pi CLI regression tests against a local, deterministic Responses stub."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent_dispatcher.agents.base import shell_with_prompt
from agent_dispatcher.agents.pi.driver import PI_PROVIDER_PATH, PiDriver
from agent_dispatcher.runs.paths import RunPaths


@contextmanager
def responses_server(
    *,
    fail_first=False,
    sibling=False,
    first_tool="phase_complete",
    repeat_tools=False,
    sibling_tool="sibling",
    sibling_arguments=None,
    first_arguments=None,
):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append(body)
            number = len(requests)
            tool_turn = repeat_tools or number == (2 if fail_first else 1)
            failed = fail_first and number == 1
            response = {
                "id": f"resp_{number}",
                "object": "response",
                "status": "failed" if failed else "completed",
                "output": [],
                "usage": {"input_tokens": 10, "output_tokens": 4},
            }
            events = []
            if failed:
                response["error"] = {
                    "code": "server_error",
                    "message": "Provider returned empty content",
                }
                events.append(("response.failed", {"response": response}))
            else:
                if tool_turn:
                    item = {
                        "type": "function_call",
                        "id": "fc_1",
                        "call_id": "call_1",
                        "name": first_tool,
                        "arguments": json.dumps(first_arguments)
                        if first_arguments is not None
                        else (
                            '{"command":"sleep 30"}'
                            if first_tool == "bash"
                            else '{"summary":"done"}'
                        ),
                        "status": "completed",
                    }
                else:
                    item = {
                        "type": "message",
                        "id": f"msg_{number}",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{"type": "output_text", "text": "Finished."}],
                    }
                events.append(
                    ("response.output_item.added", {"output_index": 0, "item": item})
                )
                events.append(
                    ("response.output_item.done", {"output_index": 0, "item": item})
                )
                response["output"] = [item]
                if tool_turn and sibling:
                    other = {
                        **item,
                        "id": "fc_2",
                        "call_id": "call_2",
                        "name": sibling_tool,
                        "arguments": json.dumps(sibling_arguments or {}),
                    }
                    events.append(
                        (
                            "response.output_item.added",
                            {"output_index": 1, "item": other},
                        )
                    )
                    events.append(
                        (
                            "response.output_item.done",
                            {"output_index": 1, "item": other},
                        )
                    )
                    response["output"].append(other)
                events.append(("response.completed", {"response": response}))
            encoded = "".join(
                f"event: {kind}\ndata: {json.dumps({'type': kind, **event})}\n\n"
                for kind, event in events
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.fixture
def pi_cli():
    path = os.environ.get("PI_TEST_CLI") or shutil.which("pi")
    if not path:
        pytest.skip(
            "Pi CLI required; set PI_TEST_CLI to the worker's pinned Pi version"
        )
    return path


def run_pi(
    pi_cli,
    tmp_path,
    base_url,
    *,
    case="accepted",
    session=None,
    extensions=(),
    extra_env=None,
    stdin_prompt=None,
    model="test-model",
    thinking="off",
):
    agent_dir = tmp_path / "pi-agent"
    agent_dir.mkdir(exist_ok=True)
    (agent_dir / "settings.json").write_text(
        json.dumps(
            {
                "retry": {"enabled": True, "maxRetries": 1, "baseDelayMs": 1},
                "compaction": {"enabled": False},
            }
        )
    )
    provider = tmp_path / "provider.ts"
    runtime_files = PiDriver().runtime_files(
        RunPaths.for_attempt("run-1", 1), run_id="run-1"
    )
    provider.write_text(runtime_files[PI_PROVIDER_PATH])
    for path, content in runtime_files.items():
        if path.endswith(".ts") and path != PI_PROVIDER_PATH:
            (tmp_path / path.rsplit("/", 1)[-1]).write_text(content)
    tools = tmp_path / "tools.ts"
    tools.write_text("""
import { writeFileSync } from 'node:fs';
import { createBashTool } from '@earendil-works/pi-coding-agent';
export default function (pi) {
  pi.registerTool(createBashTool(process.cwd()));
  pi.registerTool({
    name: 'probe', label: 'Probe', description: 'One ordinary probe',
    parameters: {type: 'object', properties: {summary: {type: 'string'}}},
    async execute() { return {content: [{type: 'text', text: 'observed'}], details: {}}; },
  });
  pi.registerTool({
    name: 'phase_complete', label: 'Complete', description: 'Record the final result',
    parameters: {type: 'object', properties: {summary: {type: 'string'}}, required: ['summary']},
    async execute(_id, args) {
      const mode = process.env.TEST_RESULT_CASE;
      const payload = {tool_name: mode === 'wrong_tool' ? 'other' : 'phase_complete',
        arguments: mode === 'wrong_arguments' ? {summary: 'different'} : args};
      if (mode !== 'missing_file') {
        writeFileSync(process.env.AGENT_DISPATCHER_RESULT_PATH,
          mode === 'malformed_file' ? '{broken' : JSON.stringify(payload));
      }
      const ack = {accepted: mode !== 'rejected', run_id: mode === 'wrong_run' ? 'run-2' : 'run-1'};
      if (mode === 'tool_error') throw new Error('Result tool failed');
      return {
        content: [{type: 'text', text: mode === 'malformed_ack' ? '{broken' : JSON.stringify(ack)}],
        details: {server: mode === 'other_server' ? 'other' : 'agent_dispatcher', tool: 'phase_complete'},
      };
    },
  });
  pi.registerTool({
    name: 'sibling', label: 'Sibling', description: 'Another tool in the same batch',
    parameters: {type: 'object', properties: {}},
    async execute() {
      await new Promise(resolve => setTimeout(resolve, 50));
      return {content: [{type: 'text', text: 'Sibling completed'}], details: {}};
    },
  });
}
""")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "PI_CODING_AGENT_DIR": str(agent_dir),
        "PI_OFFLINE": "1",
        "PI_TELEMETRY": "0",
        "PI_API": "openai-responses",
        "PI_MODEL": model,
        "PI_BASE_URL": base_url,
        "PI_API_KEY": "test-key",
        "AGENT_DISPATCHER_RUN_ID": "run-1",
        "AGENT_DISPATCHER_RESULT_PATH": str(tmp_path / "result.json"),
        "TEST_RESULT_CASE": case,
        **(extra_env or {}),
    }
    command = [
        pi_cli,
        "--mode",
        "json",
        "--no-extensions",
        "--no-skills",
        "--no-prompt-templates",
        "--no-context-files",
        "--no-builtin-tools",
        "-e",
        str(provider),
        "-e",
        str(tools),
        "--provider",
        "agent-dispatcher",
        "--model",
        model,
        "--thinking",
        thinking,
    ]
    for extension in extensions:
        command.extend(["-e", str(extension)])
    if session:
        command.extend(["--session", str(session)])
        env["AGENT_DISPATCHER_RUN_ID"] = "run-2"
        env["AGENT_DISPATCHER_RESULT_PATH"] = str(tmp_path / "next-result.json")
    if stdin_prompt is not None:
        prompt_file = tmp_path / "prompt ' input.md"
        prompt_file.write_text(stdin_prompt)
        command = shell_with_prompt(command, str(prompt_file), stdin=True)
    else:
        command.append("Finish the task.")
    completed = subprocess.run(
        command,
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    events = [
        json.loads(line)
        for line in completed.stdout.splitlines()
        if line.startswith("{")
    ]
    assert not any(event.get("type") == "extension_error" for event in events)
    return events


def test_approval_accepts_pi_composite_tool_call_id(pi_cli, tmp_path):
    from dispatcher_contracts.models import Identifier
    from pydantic import TypeAdapter

    captured = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path.endswith("/classify"):
                result = {"requires_approval": True, "reason": "test approval"}
            else:
                captured.append(body)
                TypeAdapter(Identifier).validate_python(body["tool_call_id"])
                result = {"id": "approval-test", "status": "denied"}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(result).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with responses_server(first_tool="bash") as (url, _):
            run_pi(
                pi_cli,
                tmp_path,
                url,
                extra_env={
                    "AGENT_DISPATCHER_APPROVAL_BASE_URL": f"http://127.0.0.1:{server.server_port}/approvals",
                    "AGENT_DISPATCHER_APPROVAL_TOKEN": "test-capability",
                },
            )
        assert len(captured) == 1
        assert "|" not in captured[0]["tool_call_id"]
        assert captured[0]["tool_call_id"].startswith("call_1")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_result_stops_followup_and_preserves_resumable_session(pi_cli, tmp_path):
    with responses_server() as (url, requests):
        events = run_pi(pi_cli, tmp_path, url)
        assert len(requests) == 1, "Result accepted, but Pi made another model request"
        assert not any(event["type"] == "auto_retry_start" for event in events)
        sessions = list((tmp_path / "pi-agent" / "sessions").rglob("*.jsonl"))
        assert len(sessions) == 1
        entries = [json.loads(line) for line in sessions[0].read_text().splitlines()]
        messages = [entry["message"] for entry in entries if entry["type"] == "message"]
        tool_result = next(
            message for message in messages if message["role"] == "toolResult"
        )
        assert json.loads(tool_result["content"][0]["text"])["accepted"] is True
        call = next(
            block
            for message in messages
            if message["role"] == "assistant"
            for block in message["content"]
            if block["type"] == "toolCall"
        )
        assert tool_result["toolCallId"] == call["id"]
        assert not any(message.get("stopReason") == "error" for message in messages)
        run_pi(pi_cli, tmp_path, url, session=sessions[0])
        assert len(requests) == 2, "The previous Run must not stop the resumed Run"
        assert any(
            item.get("type") == "function_call_output" for item in requests[-1]["input"]
        )


@pytest.mark.parametrize(
    "case",
    [
        "rejected",
        "wrong_run",
        "other_server",
        "missing_file",
        "malformed_file",
        "wrong_tool",
        "wrong_arguments",
        "malformed_ack",
        "tool_error",
    ],
)
def test_nonterminal_or_unverified_result_keeps_followup(pi_cli, tmp_path, case):
    with responses_server() as (url, requests):
        run_pi(pi_cli, tmp_path, url, case=case)
        assert len(requests) == 2


def test_other_tools_in_same_turn_finish_before_stopping(pi_cli, tmp_path):
    with responses_server(sibling=True) as (url, requests):
        events = run_pi(pi_cli, tmp_path, url)
        assert len(requests) == 1
        results = [
            event["message"]
            for event in events
            if event["type"] == "message_end"
            and event["message"]["role"] == "toolResult"
        ]
        assert [result["toolName"] for result in results] == [
            "phase_complete",
            "sibling",
        ]
        assert not any(result["isError"] for result in results)
        assert results[-1]["content"][0]["text"] == "Sibling completed"


def test_provider_error_before_result_still_retries(pi_cli, tmp_path):
    with responses_server(fail_first=True) as (url, requests):
        events = run_pi(pi_cli, tmp_path, url)
        assert len(requests) == 2, (
            "Retry the real failure, but not after the result is recorded"
        )
        assert (
            len([event for event in events if event["type"] == "auto_retry_start"]) == 1
        )
