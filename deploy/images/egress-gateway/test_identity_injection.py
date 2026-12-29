"""Gateway identity injection against a real mitmdump; run with:

uv run --no-project --with mitmproxy==11.0.2 --with pytest \
    python -m pytest deploy/images/egress-gateway/test_identity_injection.py -q

A fake Dispatcher answers grant lookups; local origins echo what they receive.
"""

import asyncio
import importlib.util
import json
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_proxy_integration import launch_mitmdump

HERE = Path(__file__).resolve().parent
HAS_MITMPROXY = importlib.util.find_spec("mitmproxy") is not None
requires_mitmproxy = pytest.mark.skipif(
    not HAS_MITMPROXY,
    reason="mitmproxy is required for live mitmdump integration tests",
)
PROJECT = "proj_" + "c" * 32
GATEWAY_TOKEN = "gateway-identity-fixture-token-0123456789"
GOOD, BAD = "cai_" + "a" * 43, "cai_" + "b" * 43
COOKIE_SECRET, BEARER_SECRET = "fixture-session-secret", "fixture-bearer-secret"


class Target(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.requests.append(dict(self.headers.items()))
        if self.path == "/huge":
            # Declares more than stream_body_limit allows holding to mask, then stalls.
            self.send_response_only(200)
            self.send_header("Content-Length", str(64 * 1024 * 1024))
            self.end_headers()
            self.wfile.write(b"x" * 1024)
            return
        # Reflect request headers like a debug page would.
        body = json.dumps(dict(self.headers.items())).encode()
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "sid=rotated-session-value; HttpOnly; Path=/")
        self.send_header("X-Echo-Cookie", self.headers.get("Cookie", ""))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        remaining = int(self.headers.get("Content-Length", 0))
        while remaining:
            remaining -= len(self.rfile.read(min(remaining, 1 << 20)))
        self.do_GET()

    def log_message(self, *args):
        pass


class Dispatcher(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append(body)
        if self.headers.get("Authorization") != "Bearer " + GATEWAY_TOKEN:
            status, payload = 401, {"detail": "gateway token required"}
        elif body["token"] != GOOD or body["project_id"] != PROJECT:
            status, payload = 409, {"detail": "not_holder"}
        else:
            status, payload = 200, {"ok": True, "result": {
                "site": self.server.site, "account": "A", "version": "v-fixture", "expires_at": 0,
                "cookie": "sid=" + COOKIE_SECRET, "authorization": "Bearer " + BEARER_SECRET}}
        data = json.dumps(payload).encode()
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def serve(handler, cleanup, **attributes):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    for name, value in attributes.items():
        setattr(server, name, value)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    cleanup.callback(server.server_close)
    cleanup.callback(server.shutdown)
    return server


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    if not HAS_MITMPROXY:
        pytest.skip("mitmproxy is required for live mitmdump integration tests")
    directory = tmp_path_factory.mktemp("identity-gateway")
    traffic = directory / "traffic"
    traffic.mkdir()
    (traffic / "_control.json").write_text(json.dumps({"ip_to_project": {"127.0.0.1": PROJECT}}))
    token_file = directory / "gateway-token"
    token_file.write_text(GATEWAY_TOKEN + "\n")
    with ExitStack() as cleanup:
        target = serve(Target, cleanup, requests=[])
        other = serve(Target, cleanup, requests=[])
        site = f"http://127.0.0.1:{target.server_port}"
        dispatcher = serve(Dispatcher, cleanup, calls=[], site=site)
        proxy = cleanup.enter_context(launch_mitmdump(
            directory, directory,
            "--scripts", str(HERE / "identity_injection.py"),
            "--scripts", str(HERE / "traffic_recorder.py"),
            "--set", f"traffic_dir={traffic}",
            "--set", f"identity_dispatcher_url=http://127.0.0.1:{dispatcher.server_port}",
            "--set", f"identity_token_file={token_file}",
            "--set", "stream_body_limit=64k",
        ))
        yield SimpleNamespace(proxy=proxy, target=target, other=other, dispatcher=dispatcher,
                              site=site, other_site=f"http://127.0.0.1:{other.server_port}", traffic=traffic)


def get(rig, url, headers):
    connection = HTTPConnection("127.0.0.1", rig.proxy.port, timeout=10)
    try:
        connection.putrequest("GET", url, skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", url.split("/")[2])
        for name, value in headers:
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        connection.close()


def recorded(rig, path):
    index = rig.traffic / PROJECT / "index.sqlite"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if index.exists():
            try:
                with sqlite3.connect(index) as conn:
                    rows = conn.execute(
                        "SELECT b.req_head, b.resp_head, b.resp_body FROM exchanges e "
                        "JOIN exchange_bodies b ON b.id = e.id WHERE e.url LIKE ?", (f"%{path}",)).fetchall()
            except sqlite3.OperationalError:  # The writer has not created the schema yet.
                rows = []
            if rows:
                return rows
        time.sleep(0.1)
    pytest.fail(f"no recorded exchange for {path}")


def test_injects_credentials_and_keeps_them_from_the_agent_and_the_record(rig):
    status, headers, body = get(rig, rig.site + "/me", [("X-CyberAgent-Identity", GOOD)])
    assert status == 200
    received = rig.target.requests[-1]
    assert received["Cookie"] == "sid=" + COOKIE_SECRET
    assert received["Authorization"] == "Bearer " + BEARER_SECRET
    assert not any(name.lower() == "x-cyberagent-identity" for name in received)
    # The reflected header and the rotated Set-Cookie value never reach the Agent.
    text = json.dumps(headers) + body.decode()
    assert COOKIE_SECRET not in text and BEARER_SECRET not in text and "rotated-session-value" not in text
    assert "<injected-credential>" in body.decode()
    [(req_head, resp_head, resp_body)] = recorded(rig, "/me")
    stored = req_head + resp_head + bytes(resp_body or b"").decode()
    assert COOKIE_SECRET not in stored and BEARER_SECRET not in stored and GOOD not in stored
    assert "rotated-session-value" not in stored
    assert "X-CyberAgent-Identity-Injected: A v-fixture" in req_head
    assert "Cookie:" not in req_head and "Authorization:" not in req_head


def test_lookup_is_cached_per_grant_origin_and_path(rig):
    calls = len(rig.dispatcher.calls)
    for query in ("", "?page=2", "?page=3"):
        assert get(rig, rig.site + "/again" + query, [("X-CyberAgent-Identity", GOOD)])[0] == 200
    assert len(rig.dispatcher.calls) - calls == 1
    # Cookies are scoped by path, so another path asks the browser service again.
    assert get(rig, rig.site + "/admin/again", [("X-CyberAgent-Identity", GOOD)])[0] == 200
    assert len(rig.dispatcher.calls) - calls == 2
    assert rig.dispatcher.calls[-1]["url"].endswith("/admin/again")


@pytest.mark.parametrize("case, headers, status, code", [
    ("unknown grant", [("X-CyberAgent-Identity", BAD)], 403, b"not_holder"),
    ("caller cookie", [("X-CyberAgent-Identity", GOOD), ("Cookie", "own=1")], 400, b"caller_credentials"),
    ("two grants", [("X-CyberAgent-Identity", GOOD), ("X-CyberAgent-Identity", BAD)], 400, b"invalid_request"),
])
def test_refusals_forward_nothing(rig, case, headers, status, code):
    seen = len(rig.target.requests)
    result = get(rig, rig.site + "/refused", headers)
    assert result[0] == status and code in result[2], case
    assert len(rig.target.requests) == seen


def test_other_origin_is_refused_even_with_a_valid_grant(rig):
    result = get(rig, rig.other_site + "/me", [("X-CyberAgent-Identity", GOOD)])
    assert result[0] == 403 and b"identity_scope" in result[2]
    assert rig.other.requests == []


def test_requests_without_a_grant_are_untouched(rig):
    assert get(rig, rig.site + "/plain", [("Cookie", "own=1")])[0] == 200
    assert rig.target.requests[-1]["Cookie"] == "own=1"
    assert "Authorization" not in rig.target.requests[-1]


def post(rig, url, grant, size):
    connection = HTTPConnection("127.0.0.1", rig.proxy.port, timeout=30)
    try:
        connection.request("POST", url, body=b"u" * size, headers={
            "X-CyberAgent-Identity": grant, "Content-Type": "application/octet-stream"})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def test_streamed_upload_still_gets_credentials_and_refusals_forward_nothing(rig):
    # 1 MiB > stream_body_limit: the request headers leave before the request hook.
    status, _ = post(rig, rig.site + "/upload", GOOD, 1 << 20)
    assert status == 200
    received = rig.target.requests[-1]
    assert received["Cookie"] == "sid=" + COOKIE_SECRET
    assert not any(name.lower() == "x-cyberagent-identity" for name in received)
    [(req_head, _, _)] = recorded(rig, "/upload")
    assert "X-CyberAgent-Identity-Injected: A v-fixture" in req_head and COOKIE_SECRET not in req_head
    before = len(rig.target.requests)
    status, body = post(rig, rig.site + "/upload-refused", BAD, 1 << 20)
    assert status == 403 and b"not_holder" in body
    assert len(rig.target.requests) == before


@requires_mitmproxy
@pytest.mark.parametrize("url, token", [
    ("", None),                          # nothing configured
    ("http://127.0.0.1:9", None),        # no token file
    ("http://127.0.0.1:9", "too-short"),  # not the Dispatcher's token
], ids=["unset", "no-token", "short-token"])
def test_gateway_does_not_start_without_identity_injection(tmp_path, url, token):
    # Gateway injection is the only way a Step's requests carry an identity,
    # so a gateway that cannot inject must not run at all.
    options = ["--set", f"identity_dispatcher_url={url}"]
    if token is not None:
        (tmp_path / "token").write_text(token + "\n")
        options += ["--set", f"identity_token_file={tmp_path / 'token'}"]
    result = subprocess.run(
        [sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
         "--listen-host", "127.0.0.1", "--listen-port", "0", "--set", f"confdir={tmp_path}",
         "--scripts", str(HERE / "identity_injection.py"), *options],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert "identity_" in result.stdout + result.stderr



def test_an_oversized_identity_response_is_dropped_unread(rig):
    try:
        status, _, _ = get(rig, rig.site + "/huge", [("X-CyberAgent-Identity", GOOD)])
    except (ConnectionError, HTTPException):
        status = None  # Dropped before any byte of the body was forwarded.
    assert status in (None, 502)


@requires_mitmproxy
def test_a_token_the_dispatcher_rejects_is_named_as_a_mismatch(tmp_path):
    traffic = tmp_path / "traffic"
    traffic.mkdir()
    (traffic / "_control.json").write_text(json.dumps({"ip_to_project": {"127.0.0.1": PROJECT}}))
    token_file = tmp_path / "gateway-token"
    token_file.write_text("not-the-dispatcher-token-0123456789abcdef\n")
    with ExitStack() as cleanup:
        target = serve(Target, cleanup, requests=[])
        site = f"http://127.0.0.1:{target.server_port}"
        dispatcher = serve(Dispatcher, cleanup, calls=[], site=site)
        proxy = cleanup.enter_context(launch_mitmdump(
            tmp_path, tmp_path,
            "--scripts", str(HERE / "identity_injection.py"),
            "--scripts", str(HERE / "traffic_recorder.py"),  # Defines traffic_dir.
            "--set", f"traffic_dir={traffic}",
            "--set", f"identity_dispatcher_url=http://127.0.0.1:{dispatcher.server_port}",
            "--set", f"identity_token_file={token_file}",
        ))
        rig = SimpleNamespace(proxy=proxy)
        status, _, body = get(rig, site + "/me", [("X-CyberAgent-Identity", GOOD)])
    assert status == 403 and b"gateway_token_mismatch" in body
    assert not target.requests  # Nothing reached the target.


class _FakeHeaders:
    """Minimal case-insensitive headers container matching mitmproxy.http.Headers."""

    def __init__(self, pairs=()):
        self._fields = [
            (k.encode("latin-1"), v.encode("latin-1")) for k, v in pairs
        ]

    @property
    def fields(self):
        return tuple(self._fields)

    def get_all(self, name):
        target = name.lower().encode("latin-1")
        return [v.decode("latin-1") for k, v in self._fields if k.lower() == target]

    def __contains__(self, name):
        target = name.lower().encode("latin-1")
        return any(k.lower() == target for k, _ in self._fields)

    def __delitem__(self, name):
        target = name.lower().encode("latin-1")
        self._fields = [(k, v) for k, v in self._fields if k.lower() != target]

    def __setitem__(self, name, value):
        del self[name]
        self._fields.append((name.encode("latin-1"), value.encode("latin-1")))

    def get(self, name, default=None):
        vals = self.get_all(name)
        return vals[0] if vals else default


def _load_identity_module():
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    spec = importlib.util.spec_from_file_location(
        "identity_injection_unit", HERE / "identity_injection.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_already_blocked_flow_strips_grant_and_skips_lookup():
    mod = _load_identity_module()
    addon = mod.IdentityInjection()
    lookup_calls = []

    def fail_lookup(*args, **kwargs):
        lookup_calls.append((args, kwargs))
        raise AssertionError("lookup must never be called on an already-blocked flow")

    addon.lookup = fail_lookup

    original_response = SimpleNamespace(
        status_code=403,
        content=b'{"error":"out_of_scope"}',
        headers={"X-CyberAgent-Scope-Blocked": "out_of_scope"},
    )
    headers = _FakeHeaders(
        [
            ("Host", "evil.other.example"),
            ("X-CyberAgent-Identity", GOOD),
            ("User-Agent", "CyberAgent-Test"),
        ]
    )
    flow = SimpleNamespace(
        client_conn=SimpleNamespace(peername=("127.0.0.1", 51234)),
        request=SimpleNamespace(
            scheme="https",
            pretty_host="evil.other.example",
            port=443,
            method="GET",
            path="/secret",
            pretty_url="https://evil.other.example/secret",
            headers=headers,
        ),
        response=original_response,
        metadata={},
    )

    asyncio.run(addon.requestheaders(flow))

    assert lookup_calls == []
    assert flow.response is original_response
    assert flow.response.status_code == 403
    assert "x-cyberagent-identity" not in flow.request.headers
    assert "cookie" not in flow.request.headers
    assert "authorization" not in flow.request.headers
    assert "identity_secrets" not in flow.metadata
    assert "needs_whole_response" not in flow.metadata
    recorded_names = [
        name.lower() for name, _ in flow.metadata["identity_recorded_request_fields"]
    ]
    assert b"x-cyberagent-identity" not in recorded_names
    assert b"host" in recorded_names


def test_already_blocked_flow_without_grant_header_is_untouched():
    mod = _load_identity_module()
    addon = mod.IdentityInjection()
    lookup_calls = []
    addon.lookup = lambda *a, **kw: lookup_calls.append((a, kw))

    original_response = SimpleNamespace(status_code=403, content=b'{"error":"out_of_scope"}')
    headers = _FakeHeaders([("Host", "evil.other.example")])
    flow = SimpleNamespace(
        client_conn=SimpleNamespace(peername=("127.0.0.1", 51234)),
        request=SimpleNamespace(
            scheme="https",
            pretty_host="evil.other.example",
            port=443,
            method="GET",
            path="/",
            pretty_url="https://evil.other.example/",
            headers=headers,
        ),
        response=original_response,
        metadata={},
    )

    asyncio.run(addon.requestheaders(flow))

    assert lookup_calls == []
    assert flow.response is original_response
    assert "cookie" not in flow.request.headers
    assert "authorization" not in flow.request.headers
