import json
import os
import socket
import subprocess
import sys
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread

import pytest
from dispatcher_contracts.model_faults import ModelFault

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.llm.faults import classify_model_fault, healthcheck_fault
from tests.unit.agents.test_pi_model_resume import QUOTA, quota_gateway
from tests.unit.agents.test_pi_model_resume import pinned_pi as pinned_pi
from tests.unit.agents.test_pi_result_stop import run_pi


@pytest.mark.parametrize(
    "status,message,code,expected",
    [
        (402, QUOTA, None, "quota_exhausted"),  # Live observed response, 2026-09-15.
        (
            403,
            "Insufficient quota",
            None,
            "quota_exhausted",
        ),  # Synthetic, NOT historical evidence.
        (429, "limit", "insufficient_quota", "quota_exhausted"),
        (403, "Forbidden", None, "access_or_auth_error"),
        (401, "Invalid token", None, "access_or_auth_error"),
        (402, "Payment required", None, "unknown"),
        (429, "Rate limit exceeded", None, "transient_error"),
        (503, "Unavailable", None, "transient_error"),
        # Live observed response, 2026-11-20: numeric vendor code + Chinese
        # weekly/monthly usage-limit message must classify as quota, not
        # transient (misrouting burned retries on one binding instead of
        # rotating to an alternative model).
        (
            429,
            "您已达到每周/每月使用上限，您的限额将在 2026-11-22 17:23:13 重置。",
            "1310",
            "quota_exhausted",
        ),
        (429, "本月额度已用完", None, "quota_exhausted"),
        (429, "当前用量已达上限", None, "quota_exhausted"),
        # Concurrency and request-rate caps are waits, not exhausted quota.
        (429, "请求已达到并发上限，请稍后重试", None, "transient_error"),
        (429, "请求RPM已达上限", None, "transient_error"),
        (429, "触发速率限制：请求频率已达上限", None, "transient_error"),
    ],
)
def test_fault_classification(status, message, code, expected):
    fault = classify_model_fault(
        dict(
            http_status=status, message=message, upstream_code=code, retry_after="120"
        ),
        source="healthcheck",
        redact=lambda s: s,
    )
    assert fault.kind == expected
    assert fault.retry_after == "120"
    assert ModelFault.model_validate_json(fault.model_dump_json()) == fault


def test_redacts_before_cutting_message_and_codes():
    secret = "fake-credential-for-test"
    fault = classify_model_fault(
        dict(message="x" * 4090 + secret, upstream_code=secret, retry_after=secret),
        source="model_request",
        redact=lambda s: s.replace(secret, "[REDACTED]"),
    )
    assert "fake-" not in fault.model_dump_json()
    assert len(fault.message) <= 4096


def test_non_model_output_is_not_classified_as_health_failure():
    assert healthcheck_fault("sh: 1: pi: Argument list too long", lambda s: s) is None
    assert healthcheck_fault('{"message":"quota exhausted"}', lambda s: s) is None


@contextmanager
def rejected_gateway(body, status=402):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "120")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("oversize", [False, True])
def test_actual_worker_healthcheck_captures_safe_body_and_header(oversize):
    secret = "fake-only-api-key"
    body = json.dumps({"error": {"message": QUOTA + secret}}).encode()
    if oversize:
        body = b"x" * 65530 + secret.encode() + body
    command = PiDriver().healthcheck(None)
    if os.name != "posix":
        # The probe targets Linux containers where python3 is the guaranteed
        # interpreter (PEP 394); swap in the host interpreter for local runs.
        command = [sys.executable, "-c", command[2]]
    with rejected_gateway(body) as url:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": os.environ["PATH"],
                "PI_API_KEY": secret,
                "PI_BASE_URL": url,
                "PI_MODEL": "model-a",
                "PI_API": "openai-responses",
                # Windows urllib falls back to registry proxies when the
                # environment has none; keep the loopback gateway direct.
                "no_proxy": "127.0.0.1,localhost",
                "NO_PROXY": "127.0.0.1,localhost",
                # Python 3.14 eagerly builds an SSLContext inside urlopen;
                # on Windows that requires SYSTEMROOT even for plain http.
                **({"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}),
            },
        )
    assert result.returncode == 1
    assert (
        secret not in result.stdout + result.stderr and "fake-only" not in result.stdout
    )
    fault = healthcheck_fault(result.stdout, lambda s: s)
    assert fault.http_status == 402 and fault.retry_after == "120"
    assert fault.kind == ("unknown" if oversize else "quota_exhausted")
    assert not result.stderr


@contextmanager
def closing_gateway():
    """Accept then close without any HTTP status: instant RemoteDisconnected."""
    server = socket.create_server(("127.0.0.1", 0))
    stop = Event()

    def serve():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except OSError:
                continue
            conn.close()

    thread = Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.getsockname()[1]}/v1"
    finally:
        stop.set()
        server.close()
        thread.join()


@contextmanager
def refused_gateway():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    yield f"http://127.0.0.1:{port}/v1"


@pytest.mark.parametrize("gateway", [closing_gateway, refused_gateway])
@pytest.mark.skipif(os.name != "posix", reason="python3 probe subprocess required")
def test_transport_failures_emit_structured_fault(gateway):
    with gateway() as url:
        result = subprocess.run(
            PiDriver().healthcheck(None),
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": os.environ["PATH"],
                "PI_API_KEY": "fake-only-api-key",
                "PI_BASE_URL": url,
                "PI_MODEL": "model-a",
                "PI_API": "openai-responses",
            },
        )
    assert result.returncode == 1
    fault = healthcheck_fault(result.stdout, lambda s: s)
    assert fault is not None and fault.source == "healthcheck"
    assert fault.http_status is None and fault.kind == "unknown"
    assert result.stdout.startswith('{"type": "dispatcher_model_response"')
    assert not result.stderr.strip()


@contextmanager
def filtered_stream_gateway():
    body = (
        'data: {"id":"chat-filtered","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}\n\n'
        'data: {"id":"chat-filtered","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"content_filter"}]}\n\n'
        'data: [DONE]\n\n'
    ).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("X-Bce-Request-Id", "filtered-request-123")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_real_pi_http_200_filter_keeps_gateway_trace(pinned_pi, tmp_path, caplog):
    with filtered_stream_gateway() as url:
        events = run_pi(pinned_pi, tmp_path, url, extra_env={"PI_API": "openai-completions"})
    parser = PiDriver().event_parser(None)
    parsed = parser.feed("".join(json.dumps(event) + "\n" for event in events), "")
    assert parser.state["model_fault"].http_status == 200
    assert "content_filter" in parser.state["model_fault"].message
    assert not any(event.kind == "phase" and '"model_request"' in event.content for event in parsed)
    snapshots = [json.loads(record.message.removeprefix("model_request "))
                 for record in caplog.records if record.name == "agent_dispatcher.model_requests"]
    error = next(value for value in snapshots if value.get("state") == "model_error")
    assert error["request_id"]
    assert error["upstream_request_ids"]["x-bce-request-id"] == "filtered-request-123"
    assert error["finish_reasons"] == ["content_filter"]


def test_real_pi_request_fault_is_structured_and_cleared_after_success(
    pinned_pi, tmp_path
):
    driver = PiDriver()
    parser = driver.event_parser(None)
    with quota_gateway("openai-responses", "openai-responses") as (url, _):
        events = run_pi(pinned_pi, tmp_path, url, model="model-a")
        parsed = parser.feed("".join(json.dumps(event) + "\n" for event in events), "")
        fault = parser.state["model_fault"]
        assert fault.kind == "quota_exhausted" and fault.http_status == 402, [
            (e.get("type"), e.get("http_status")) for e in events
        ]
        assert fault.retry_after == "120"
        assert any(event.kind == "error" and QUOTA in event.content for event in parsed)
        (session,) = (tmp_path / "pi-agent" / "sessions").rglob("*.jsonl")
        events = run_pi(pinned_pi, tmp_path, url, session=session, model="model-b")
        parser.feed("".join(json.dumps(event) + "\n" for event in events), "")
        assert parser.state["model_fault"] is None
