"""Model transport metadata survives successful HTTP streams without logging bodies."""

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from agent_dispatcher.agents.pi.driver import PiDriver

MODULE = Path(__file__).resolve().parents[3] / "src/agent_dispatcher/agents/pi/model-errors.ts"
SECRET = "fake-diagnostic-api-key"


def inspect_transport(tmp_path, body, *, content_type="text/event-stream", cancel=False):
    response_path = tmp_path / "response.txt"
    # Protocol bytes must not undergo Windows text-mode LF -> CRLF translation.
    response_path.write_bytes(body.encode("utf-8"))
    script = tmp_path / "inspect.mjs"
    script.write_text(
        """
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {modelErrorFetch} from __MODULE__;
const raw = readFileSync(process.env.RESPONSE_PATH);
const cancelled = process.env.CANCEL === '1';
let offset = 0;
const stream = new ReadableStream({pull(controller) {
  if (cancelled) {if (!offset) {controller.enqueue(raw); offset = raw.length;} return;}
  if (offset === raw.length) {controller.close(); return;}
  const end = Math.min(offset + 23, raw.length);
  controller.enqueue(raw.subarray(offset, end)); offset = end;
}});
const wrapped = modelErrorFetch(async () => new Response(stream, {
  status: 200,
  headers: {'Content-Type': process.env.CONTENT_TYPE,
            'X-Bce-Request-Id': 'upstream-123', 'X-Request-Id': process.env.PI_API_KEY,
            'Set-Cookie': 'PRIVATE_COOKIE'},
}));
const response = await wrapped('https://private-user:PRIVATE_PASSWORD@gateway.test/v1/chat/completions?token=PRIVATE_QUERY', {
  method: 'POST', body: JSON.stringify({model: 'test',
    messages: [{role: 'user', content: 'PRIVATE_SOURCE_AND_PROMPT'}],
    tools: [{type: 'function', function: {name: 'record_inventory', description: 'PRIVATE_TOOL_SCHEMA'}}],
  }),
});
assert.equal(response.status, 200);
if (cancelled) {
  const reader = response.body.getReader();
  assert.deepEqual(Buffer.from((await reader.read()).value), raw);
  await reader.cancel();
} else {
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), raw);
}
""".replace("__MODULE__", json.dumps(MODULE.as_uri()))
    )
    completed = subprocess.run(
        ["node", "--experimental-strip-types", str(script)],
        capture_output=True,
        text=True,
        timeout=15,
        env={**os.environ, "PI_API_KEY": SECRET, "PI_MODEL": "diagnostic-test",
             "RESPONSE_PATH": str(response_path), "CONTENT_TYPE": content_type,
             "CANCEL": "1" if cancel else "0"},
    )
    assert completed.returncode == 0, completed.stderr
    output = completed.stdout + completed.stderr
    for private in (SECRET, "PRIVATE_SOURCE_AND_PROMPT", "PRIVATE_TOOL_SCHEMA",
                    "PRIVATE_PASSWORD", "PRIVATE_QUERY", "PRIVATE_COOKIE", "PRIVATE_COMPLETION"):
        assert private not in output
    records = [json.loads(line) for line in completed.stdout.splitlines()]
    assert all(record["type"] == "dispatcher_model_response" for record in records)
    assert len({record["request_id"] for record in records}) == 1
    assert all(len(json.dumps(record)) < 5000 for record in records)
    return records


def sse(*items):
    return "".join("data: " + json.dumps(item) + "\r\n\r\n" for item in items) + "data: [DONE]\n\n"


def test_http_200_content_filter_is_logged_and_original_stream_is_unchanged(tmp_path):
    body = sse(
        {"id": "response-1", "choices": [{"delta": {"content": "PRIVATE_COMPLETION"}}]},
        {"choices": [{"finish_reason": "content_filter", "content_filter_results": {
            "violence": {"filtered": True, "severity": "high", "text": "PRIVATE_COMPLETION"},
            "PRIVATE_COMPLETION": {"filtered": True},
        }}]},
    )
    records = inspect_transport(tmp_path, body)
    start = records[0]
    assert start["stage"] == "started"
    assert start["endpoint"] == "https://gateway.test/v1/chat/completions"
    assert start["message_count"] == start["tool_count"] == 1
    assert len(start["request_sha256"]) == 64
    headers = next(r for r in records if r["stage"] == "headers")
    assert headers["http_status"] == 200
    assert headers["upstream_request_ids"]["x-bce-request-id"] == "upstream-123"
    assert headers["upstream_request_ids"]["x-request-id"] == "[REDACTED]"
    end = records[-1]
    assert end["stage"] == "complete"
    assert end["finish_reasons"] == ["content_filter"]
    assert end["response_id"] == "response-1"
    assert end["filter_results"] == {"completion": {"violence": {"filtered": True, "severity": "high"}}}
    assert end["response_bytes"] == len(body.encode())
    assert not end["diagnostic_truncated"]


@pytest.mark.parametrize("event,reason", [
    ({"type": "response.incomplete", "response": {"id": "resp-2", "status": "incomplete",
      "incomplete_details": {"reason": "content_filter"}}}, "content_filter"),
    ({"type": "message_delta", "delta": {"stop_reason": "refusal"}}, "refusal"),
])
def test_other_provider_finish_reasons_are_captured(tmp_path, event, reason):
    records = inspect_transport(tmp_path, sse(event))
    assert records[-1]["finish_reasons"] == [reason]


def test_json_success_can_still_contain_upstream_error_code(tmp_path):
    records = inspect_transport(tmp_path, json.dumps({"error_code": 336007, "error_msg": "PRIVATE_COMPLETION"}),
                                content_type="application/json")
    assert records[-1]["upstream_code"] == "336007"


def test_oversized_event_is_skipped_without_losing_following_finish_reason(tmp_path):
    records = inspect_transport(tmp_path, sse(
        {"choices": [{"delta": {"content": "x" * 100000}}]},
        {"choices": [{"finish_reason": "content_filter"}]},
    ))
    assert records[-1]["diagnostic_truncated"]
    assert records[-1]["finish_reasons"] == ["content_filter"]


def test_filter_metadata_is_emitted_before_sdk_cancels_stream(tmp_path):
    records = inspect_transport(tmp_path, sse({"choices": [{"finish_reason": "content_filter"}]}), cancel=True)
    assert any(r["stage"] == "provider_event" and r["finish_reasons"] == ["content_filter"] for r in records)


def test_driver_keeps_http_200_trace_in_logs_not_phase_events(caplog):
    driver = PiDriver()
    state = driver.new_event_state()
    driver.parse_event({"type": "turn_start"}, state)
    diagnostics = []
    for event in (
        {"stage": "started", "request_id": "request-1", "request_sha256": hashlib.sha256(b"payload").hexdigest()},
        {"stage": "headers", "request_id": "request-1", "http_status": 200,
         "upstream_request_ids": {"x-bce-request-id": "upstream-123"}},
        {"stage": "provider_event", "request_id": "request-1", "finish_reasons": ["content_filter"]},
    ):
        diagnostics += driver.parse_event({"type": "dispatcher_model_response", **event}, state)
    error_events = driver.parse_event({"type": "message_end", "message": {
        "role": "assistant", "stopReason": "error", "errorMessage": "Provider finish_reason: content_filter",
    }}, state)
    assert state["model_fault"].http_status == 200
    assert diagnostics == []
    assert [event.kind for event in error_events] == ["error"]
    snapshot = next(json.loads(record.message.removeprefix("model_request "))
                    for record in caplog.records if record.name == "agent_dispatcher.model_requests")
    assert snapshot["turn_index"] == 1
    assert snapshot["state"] == "model_error"
    assert snapshot["request_id"] == "request-1"
    assert snapshot["finish_reasons"] == ["content_filter"]
    assert snapshot["upstream_request_ids"] == {"x-bce-request-id": "upstream-123"}
    driver.parse_event({"type": "dispatcher_model_response", "stage": "started", "request_id": "request-2"}, state)
    assert "http_status" not in state["model_response"]
    assert "finish_reasons" not in state["model_response"]


def test_successful_request_emits_one_operational_log_and_no_timeline_event(caplog):
    driver = PiDriver()
    state = driver.new_event_state()
    events = []
    with caplog.at_level("INFO", logger="agent_dispatcher.model_requests"):
        for stage, extra in [
            ("started", {"run_id": "run-1", "attempt": 2, "model": "test"}),
            ("headers", {"http_status": 200}),
            ("provider_event", {"finish_reasons": ["tool_calls"]}),
            ("complete", {"response_bytes": 100}),
        ]:
            events += driver.parse_event({"type": "dispatcher_model_response", "stage": stage,
                                          "request_id": "request-1", **extra}, state)
    records = [record for record in caplog.records if record.name == "agent_dispatcher.model_requests"]
    assert events == []
    assert len(records) == 1
    summary = json.loads(records[0].message.removeprefix("model_request "))
    assert summary["run_id"] == "run-1" and summary["attempt"] == 2
    assert summary["http_status"] == 200 and summary["finish_reasons"] == ["tool_calls"]
