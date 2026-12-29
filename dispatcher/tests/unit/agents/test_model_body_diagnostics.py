"""Offline body-read failures/cancellation; no network, model or real credentials."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from agent_dispatcher.agents.pi.driver import PiDriver

ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "src/agent_dispatcher/agents/pi/model-errors.ts"
FIXTURE = ROOT / "tests/fixtures/model-body-diagnostics.mjs"
SECRET = "fake-body-diagnostic-api-key"


def inspect_body(mode, policy="inherit"):
    result = subprocess.run(
        ["node", "--experimental-strip-types", str(FIXTURE), mode],
        capture_output=True,
        text=True,
        timeout=15,
        env={
            **os.environ,
            "MODEL_ERRORS_MODULE": MODULE.as_uri(),
            "PI_API_KEY": SECRET,
            "PI_MODEL": "body-diagnostic-test",
            "PI_MODEL_PROXY_POLICY": policy,
            "HTTP_PROXY": "http://proxy-user:proxy-password@proxy.invalid:8080",
            "HTTPS_PROXY": "http://proxy-user:proxy-password@proxy.invalid:8080",
        },
    )
    assert result.returncode == 0, result.stderr
    output = result.stdout + result.stderr
    for secret in (
        SECRET, "proxy-user", "proxy-password", "PRIVATE_ERROR", "PRIVATE_BODY",
        "PRIVATE_COMPLETION", "PRIVATE_HEADERS", "PRIVATE_CANCEL_REASON",
        "PRIVATE_PROMPT", "PRIVATE_TOOL_SCHEMA", "PRIVATE_QUERY", "PRIVATE_COOKIE",
        "URL_PRIVATE_PASSWORD", "PRIVATE_BASIC", "PRIVATE_POLICY",
    ):
        assert secret not in output
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records and all(r["type"] == "dispatcher_model_response" for r in records)
    assert len({r["request_id"] for r in records}) == 1
    assert all(len(json.dumps(r)) < 5000 for r in records)
    return records


def terminal(records, stage):
    return next(record for record in records if record["stage"] == stage)


@pytest.mark.parametrize("mode", ["normal", "normal-crlf"])
def test_normal_bytes_and_protocol_end_are_preserved(mode):
    records = inspect_body(mode)
    end = terminal(records, "complete")
    assert end["protocol_done"] is True
    assert end["protocol_events"] == 2
    assert end["finish_reasons"] == ["stop"]
    assert end["response_bytes"] > 0 and end["response_chunks"] > 1
    assert end["elapsed_ms"] >= end["ttfb_ms"]
    assert end["body_elapsed_ms"] >= 0
    assert not any(r["stage"] in {"body_error", "body_abort", "body_cancel"} for r in records)


def test_ninety_kib_event_only_limits_diagnostics_not_forwarded_body():
    records = inspect_body("oversize")
    end = terminal(records, "complete")
    assert end["response_bytes"] > 90 * 1024
    assert end["diagnostic_truncated"] is True
    assert end["finish_reasons"] == ["stop"]
    assert end["protocol_done"] is True


def test_body_reader_failure_keeps_original_error_safe_cause_and_real_time():
    records = inspect_body("body-error")
    headers = terminal(records, "headers")
    end = terminal(records, "body_error")
    assert end["error_type"] == "TypeError"
    assert end["cause"]["error_type"] == "SocketError"
    assert end["cause"]["transport_code"] == "UND_ERR_SOCKET"
    assert end["cause"]["socket"] == {
        "remoteAddress": "198.18.1.40", "remotePort": 15818,
        "localAddress": "172.17.0.2", "localPort": 12345,
        "bytesRead": 901, "bytesWritten": 1801,
    }
    assert end["elapsed_ms"] >= headers["elapsed_ms"] + 30
    assert end["ttfb_ms"] == headers["ttfb_ms"]
    assert end["idle_ms"] >= 30
    assert end["response_bytes"] > 0 and end["response_chunks"] == 1
    assert end["protocol_done"] is False and end["local_abort"] is False
    assert "upstream_code" not in end
    assert not any(r["stage"] == "complete" for r in records)


def test_fetch_failure_keeps_original_exception_and_connect_status_separate():
    end = terminal(inspect_body("fetch-error"), "transport_error")
    assert end["error_type"] == "TypeError"
    assert end["proxy_http_status"] == 407
    assert end["cause"]["cause"]["transport_code"] == "UND_ERR_ABORTED"
    assert "http_status" not in end and "upstream_code" not in end


def test_local_abort_is_not_a_remote_body_failure():
    records = inspect_body("abort")
    end = terminal(records, "body_abort")
    assert end["local_abort"] is True
    assert end["error_type"] == "AbortError"
    assert not any(r["stage"] == "body_error" for r in records)


@pytest.mark.parametrize("mode,reason,done", [
    ("cancel", "consumer_cancel", False),
    ("cancel-done", "protocol_done", True),
    ("sse-error-cancel", "provider_error", True),
])
def test_consumer_cancel_reason_reaches_source_without_failure(mode, reason, done):
    records = inspect_body(mode)
    end = terminal(records, "body_cancel")
    assert end["cancel_reason"] == reason
    assert end["protocol_done"] is done
    assert not any(r["stage"] in {"body_error", "transport_error", "body_abort"} for r in records)


def test_added_reader_does_not_read_ahead_of_pipe_through():
    records = inspect_body("backpressure")
    assert terminal(records, "body_cancel")["response_chunks"] <= 2


@pytest.mark.parametrize("mode", ["sse-error", "sse-event-error"])
def test_http_200_sse_error_is_distinct_from_reader_failure(mode):
    records = inspect_body(mode)
    assert terminal(records, "headers")["http_status"] == 200
    assert any(r["stage"] == "provider_event" and r.get("sse_error") for r in records)
    end = terminal(records, "complete")
    assert end["sse_error"] is True
    assert "error_type" not in end and "transport_code" not in end
    if mode == "sse-error":
        assert end["upstream_code"] == "vendor_failure"
    assert not any(r["stage"] == "body_error" for r in records)


def test_aggregate_transport_errors_and_ip_zones_remain_bounded():
    end = terminal(inspect_body("aggregate-error"), "transport_error")
    assert end["error_type"] == "AggregateError"
    assert "transport_code" not in end  # oversized unknown codes are omitted
    assert end["cause"]["socket"]["remoteAddress"] == "fe80::1"
    assert len(json.dumps(end)) < 5000


@pytest.mark.parametrize("policy,expected", [("inherit", "inherit"), ("direct", "direct"), ("PRIVATE_POLICY", "inherit")])
def test_transport_policy_is_logged_as_only_known_enum(policy, expected):
    records = inspect_body("normal", policy=policy)
    assert records[0]["transport_policy"] == expected


def test_existing_http_error_redaction_also_removes_proxy_and_basic_auth():
    records = inspect_body("http-error-redaction")
    end = terminal(records, "error")
    assert end["http_status"] == 403
    assert end["upstream_code"] == "safe_code"
    assert "[REDACTED]" in end["message"]


def diagnostic(driver, state, stage, **extra):
    return driver.parse_event({
        "type": "dispatcher_model_response", "request_id": "request-1", "stage": stage, **extra,
    }, state)


def test_driver_body_error_snapshot_survives_later_cancel_without_policy_change(caplog):
    driver = PiDriver()
    state = driver.new_event_state()
    driver.parse_event({"type": "turn_start"}, state)
    with caplog.at_level("INFO", logger="agent_dispatcher.model_requests"):
        assert diagnostic(driver, state, "started", elapsed_ms=0) == []
        assert diagnostic(driver, state, "headers", http_status=200, elapsed_ms=2, ttfb_ms=2) == []
        assert diagnostic(driver, state, "body_error", elapsed_ms=120, response_bytes=100,
                          cause={"error_type": "SocketError", "transport_code": "UND_ERR_SOCKET"}) == []
        assert diagnostic(driver, state, "body_cancel", elapsed_ms=121, cancel_reason="consumer_cancel") == []
        events = driver.parse_event({"type": "message_end", "message": {
            "role": "assistant", "stopReason": "error", "errorMessage": "terminated",
        }}, state)
    assert len(events) == 1 and events[0].kind == "error"
    assert state["model_response"]["stage"] == "body_error"
    assert state["model_response"]["elapsed_ms"] == 120
    fault = state["model_fault"]
    assert fault.kind == "unknown" and fault.http_status == 200
    assert fault.upstream_code is None and fault.source == "model_request"
    logs = [json.loads(r.message.removeprefix("model_request ")) for r in caplog.records
            if r.name == "agent_dispatcher.model_requests"]
    failure = next(r for r in logs if r["state"] == "model_error")
    assert failure["elapsed_ms"] == 120
    assert failure["cause"]["transport_code"] == "UND_ERR_SOCKET"
    assert "cancel_reason" not in failure


def test_driver_old_cancel_cannot_pollute_new_request():
    driver = PiDriver()
    state = driver.new_event_state()
    diagnostic(driver, state, "started")
    driver.parse_event({"type": "dispatcher_model_response", "stage": "started",
                        "request_id": "request-2", "elapsed_ms": 0}, state)
    diagnostic(driver, state, "body_cancel", elapsed_ms=999, cancel_reason="protocol_done")
    assert state["model_response"]["request_id"] == "request-2"
    assert state["model_response"]["elapsed_ms"] == 0
    assert "cancel_reason" not in state["model_response"]
