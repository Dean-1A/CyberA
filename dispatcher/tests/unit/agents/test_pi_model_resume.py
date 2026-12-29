"""Pinned real Pi + loopback SSE APIs: no credentials, provider spend, or database.

The fake model issues a real bash tool once, then exhausts its balance. A second
Pi process must replay the same session through the replacement API. This proves
wire/history compatibility, not the reasoning quality of real provider models.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tests.unit.agents.test_pi_result_stop import run_pi

APIS = ["openai-responses", "openai-completions", "anthropic-messages"]
OBSERVATION = "observation-from-original-tool-73"
QUOTA = "Grok Build usage balance exhausted (reset after 2m)"
COMMAND = f"printf 'once\\n' >> side-effects.txt; printf '{OBSERVATION}'"


def stream_response(api, model, *, tool):
    arguments = json.dumps({"command": COMMAND})
    if api == "openai-responses":
        item = (
            dict(
                type="function_call",
                id="fc_probe",
                call_id="call_probe",
                name="bash",
                arguments=arguments,
                status="completed",
            )
            if tool
            else dict(
                type="message",
                id="msg_done",
                role="assistant",
                status="completed",
                content=[dict(type="output_text", text=OBSERVATION)],
            )
        )
        response = dict(
            id="resp_probe",
            object="response",
            status="completed",
            output=[item],
            usage=dict(input_tokens=10, output_tokens=4),
        )
        events = [
            ("response.output_item.added", dict(output_index=0, item=item)),
            ("response.output_item.done", dict(output_index=0, item=item)),
            ("response.completed", dict(response=response)),
        ]
    elif api == "anthropic-messages":
        block = (
            dict(type="tool_use", id="call_probe", name="bash", input={})
            if tool
            else dict(type="text", text="")
        )
        delta = (
            dict(type="input_json_delta", partial_json=arguments)
            if tool
            else dict(type="text_delta", text=OBSERVATION)
        )
        events = [
            (
                "message_start",
                dict(
                    message=dict(
                        id="msg_probe",
                        type="message",
                        role="assistant",
                        model=model,
                        content=[],
                        usage=dict(input_tokens=10, output_tokens=0),
                    )
                ),
            ),
            ("content_block_start", dict(index=0, content_block=block)),
            ("content_block_delta", dict(index=0, delta=delta)),
            ("content_block_stop", dict(index=0)),
            (
                "message_delta",
                dict(
                    delta=dict(
                        stop_reason="tool_use" if tool else "end_turn",
                        stop_sequence=None,
                    ),
                    usage=dict(output_tokens=4),
                ),
            ),
            ("message_stop", {}),
        ]
    else:
        delta = (
            dict(
                role="assistant",
                tool_calls=[
                    dict(
                        index=0,
                        id="call_probe",
                        type="function",
                        function=dict(name="bash", arguments=arguments),
                    )
                ],
            )
            if tool
            else dict(role="assistant", content=OBSERVATION)
        )
        chunk = dict(
            id="chat_probe", object="chat.completion.chunk", created=1, model=model
        )
        payloads = [
            {**chunk, "choices": [dict(index=0, delta=delta, finish_reason=None)]},
            {
                **chunk,
                "choices": [
                    dict(
                        index=0,
                        delta={},
                        finish_reason="tool_calls" if tool else "stop",
                    )
                ],
            },
        ]
        return (
            "".join(f"data: {json.dumps(p)}\n\n" for p in payloads) + "data: [DONE]\n\n"
        ).encode()
    return "".join(
        f"event: {kind}\ndata: {json.dumps({'type': kind, **data})}\n\n"
        for kind, data in events
    ).encode()


@contextmanager
def quota_gateway(source_api, target_api):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, body))
            source = body["model"] == "model-a"
            tool = source and len(requests) == 1
            if source and not tool:
                payload = json.dumps({"error": {"message": QUOTA}}).encode()
                self.send_response(402)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", "120")
            else:
                payload = stream_response(
                    source_api if source else target_api, body["model"], tool=tool
                )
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


@pytest.fixture
def pinned_pi():
    cli = os.environ.get("PI_TEST_CLI")
    if not cli:
        pytest.skip("Set PI_TEST_CLI to the worker's pinned Pi 1.4.0 CLI")
    assert shutil.which(cli), f"Pi CLI missing: {cli}"
    result = subprocess.run(
        [cli, "--version"],
        capture_output=True,
        text=True,
        timeout=10,
        env={"PATH": os.environ["PATH"], "PI_OFFLINE": "1", "PI_TELEMETRY": "0"},
    )
    assert result.returncode == 0 and result.stdout.strip() == "1.4.0"
    return cli


def test_real_pi_history_adapter_preserves_results_not_foreign_signatures(pinned_pi):
    root = next(
        parent
        for parent in Path(pinned_pi).resolve().parents
        if (parent / "package.json").is_file()
    )
    fixture = Path(__file__).resolve().parents[2] / "fixtures/pi-model-history.mjs"
    result = subprocess.run(
        ["node", str(fixture), str(root)], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["version"] == "1.4.0"


@pytest.mark.parametrize("source_api", APIS)
@pytest.mark.parametrize("target_api", APIS)
def test_quota_then_different_model_resumes_real_session(
    pinned_pi, tmp_path, source_api, target_api
):
    with quota_gateway(source_api, target_api) as (url, requests):
        run_pi(
            pinned_pi, tmp_path, url, model="model-a", extra_env={"PI_API": source_api}
        )
        (session,) = (tmp_path / "pi-agent" / "sessions").rglob("*.jsonl")
        before = session.read_bytes()
        entries = [json.loads(line) for line in before.splitlines()]
        header = entries[0]
        messages = [entry["message"] for entry in entries if entry["type"] == "message"]
        assert any(
            m.get("stopReason") == "error" and QUOTA in m.get("errorMessage", "")
            for m in messages
        )
        results = [m for m in messages if m["role"] == "toolResult"]
        assert len(results) == 1 and OBSERVATION in json.dumps(results[0])
        assert (tmp_path / "side-effects.txt").read_text() == "once\n"
        count = len(requests)

        events = run_pi(
            pinned_pi,
            tmp_path,
            url,
            session=session,
            model="model-b",
            extra_env={"PI_API": target_api},
        )
        assert len(requests) == count + 1
        path, body = requests[-1]
        assert body["model"] == "model-b"
        assert urlsplit(path).path == (
            {
                "openai-responses": "/v1/responses",
                "openai-completions": "/v1/chat/completions",
                "anthropic-messages": "/v1/messages",
            }[target_api]
        )
        history = body.get("input", body.get("messages"))
        assert OBSERVATION in json.dumps(history)
        assert QUOTA not in json.dumps(history), "Do not replay errored assistant turns"
        assert (tmp_path / "side-effects.txt").read_text() == "once\n"
        assert session.read_bytes().startswith(before), (
            "Preserve original append-only history"
        )
        after = [json.loads(line) for line in session.read_text().splitlines()]
        assert after[0] == header and header["cwd"] == str(tmp_path)
        assert len(list((tmp_path / "pi-agent" / "sessions").rglob("*.jsonl"))) == 1
        # Pi CLI --model overrides the restored model without appending a
        # model_change entry. Dispatcher must audit the switch on the new Run;
        # both the actual request and persisted assistant identify model-b.
        persisted = [
            e["message"]
            for e in after
            if e["type"] == "message" and e["message"]["role"] == "assistant"
        ]
        assert persisted[-1]["model"] == "model-b"
        final = [
            e["message"]
            for e in events
            if e.get("type") == "message_end" and e["message"]["role"] == "assistant"
        ]
        assert final[-1]["stopReason"] == "stop" and final[-1]["model"] == "model-b"
