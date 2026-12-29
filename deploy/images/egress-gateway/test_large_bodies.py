"""Large requests and responses stream through a real mitmdump; run with:

uv run --no-project --with mitmproxy==11.0.2 --with pytest \
    python -m pytest deploy/images/egress-gateway/test_large_bodies.py -q

The receiver must get every byte, the gateway must not hold the body in memory,
the recording must say how much of it it kept, and header addons must still
change a streamed upload (its headers leave before the request hook). An
identity response is never streamed unmasked, and holding it stays bounded by
stream_body_limit.
"""

import gzip
import hashlib
import json
import sqlite3
import subprocess
import threading
import time
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_identity_injection import (
    COOKIE_SECRET,
    GATEWAY_TOKEN,
    GOOD,
    Dispatcher,
    get,
    serve,
)
from test_identity_injection import PROJECT as IDENTITY_PROJECT
from test_identity_injection import recorded as identity_recorded
from test_proxy_integration import launch_mitmdump

HERE = Path(__file__).resolve().parent
PROJECT = "proj_" + "d" * 32
LIMIT = 64 * 1024
MIB = 1024 * 1024
CHUNK = bytes(range(256)) * 4096  # 1 MiB, never all zero


def payload(size):
    return (CHUNK * (size // len(CHUNK) + 1))[:size]


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        kind, _, size = self.path.strip("/").partition("/")
        size = int(size)
        if kind == "length":
            self.send_response_only(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            for start in range(0, size, len(CHUNK)):
                self.wfile.write(CHUNK[: min(len(CHUNK), size - start)])
            return
        body = payload(size)
        if kind == "gzip":
            body = gzip.compress(body)
        self.send_response_only(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Transfer-Encoding", "chunked")
        if kind == "gzip":
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        for start in range(0, len(body), 256 * 1024):
            part = body[start : start + 256 * 1024]
            self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def do_POST(self):
        """Read the upload as it arrives and report its size, digest and UA."""
        digest, size = hashlib.sha256(), 0
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            while (length := int(self.rfile.readline().split(b";")[0], 16)) > 0:
                while length:
                    part = self.rfile.read(min(length, MIB))
                    digest.update(part)
                    size += len(part)
                    length -= len(part)
                self.rfile.readline()
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
        else:
            remaining = int(self.headers.get("Content-Length", 0))
            while remaining:
                part = self.rfile.read(min(remaining, MIB))
                digest.update(part)
                size += len(part)
                remaining -= len(part)
        body = json.dumps({"size": size, "sha256": digest.hexdigest(),
                           "user_agent": self.headers.get("User-Agent", "")}).encode()
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    directory = tmp_path_factory.mktemp("large-bodies")
    traffic = directory / "traffic"
    traffic.mkdir()
    (traffic / "_control.json").write_text(json.dumps({"ip_to_project": {"127.0.0.1": PROJECT}}))
    with ExitStack() as cleanup:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cleanup.callback(server.server_close)
        cleanup.callback(server.shutdown)
        proxy = cleanup.enter_context(launch_mitmdump(
            directory, directory,
            "--scripts", str(HERE / "traffic_recorder.py"),
            "--set", f"traffic_dir={traffic}",
            "--set", f"stream_body_limit={LIMIT // 1024}k",
            "--set", "anticomp=false",
        ))
        yield SimpleNamespace(proxy=proxy, origin=f"http://127.0.0.1:{server.server_port}", traffic=traffic)


def fetch(rig, path):
    connection = HTTPConnection("127.0.0.1", rig.proxy.port, timeout=60)
    try:
        connection.request("GET", rig.origin + path, headers={"Accept-Encoding": "identity"})
        response = connection.getresponse()
        digest, size = hashlib.sha256(), 0
        while chunk := response.read(MIB):
            digest.update(chunk)
            size += len(chunk)
        return response.status, size, digest.hexdigest()
    finally:
        connection.close()


def upload(rig, path, size, *, chunked=False):
    """POST ``size`` bytes, sent in 1 MiB pieces so the client holds little."""
    def pieces():
        for start in range(0, size, len(CHUNK)):
            yield CHUNK[: min(len(CHUNK), size - start)]

    headers = {"Content-Type": "application/octet-stream", "User-Agent": "uploader/1"}
    if not chunked:
        headers["Content-Length"] = str(size)
    connection = HTTPConnection("127.0.0.1", rig.proxy.port, timeout=120)
    try:
        connection.request("POST", rig.origin + path, body=pieces(), headers=headers,
                           encode_chunked=chunked)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def recorded(rig, path, side="resp"):
    index = rig.traffic / PROJECT / "index.sqlite"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if index.exists():
            try:
                with sqlite3.connect(index) as conn:
                    row = conn.execute(
                        f"SELECT e.{side}_len, b.{side}_state, b.{side}_body, b.{side}_blob FROM exchanges e "
                        "JOIN exchange_bodies b ON b.id = e.id WHERE e.url LIKE ?", (f"%{path}",)
                    ).fetchone()
            except sqlite3.OperationalError:
                row = None
            if row:
                return row
        time.sleep(0.1)
    pytest.fail(f"no recorded exchange for {path}")


def kept(rig, row):
    _, _, inline, blob = row
    if blob:
        return (rig.traffic / PROJECT / "blobs" / blob[:2] / blob).read_bytes()
    return bytes(inline)


@pytest.mark.parametrize("path", ["/length/" + str(5 * MIB), "/chunked/" + str(3 * MIB)])
def test_large_response_streams_whole_and_records_a_marked_prefix(rig, path):
    size = int(path.rsplit("/", 1)[1])
    status, received, digest = fetch(rig, path)
    assert (status, received) == (200, size)
    assert digest == hashlib.sha256(payload(size)).hexdigest()
    row = recorded(rig, path)
    assert row[0] == size and row[1] == "truncated"
    assert kept(rig, row) == payload(LIMIT)


@pytest.mark.parametrize(("path", "body"), [
    ("/chunked/1000", payload(1000)),        # unknown length, small: kept whole
    ("/gzip/20000", payload(20000)),         # decoded like get_content()
    ("/length/2000", payload(2000)),         # known small length: never streamed
])
def test_small_responses_are_recorded_whole(rig, path, body):
    status, received, _ = fetch(rig, path)
    assert status == 200
    row = recorded(rig, path)
    assert row[1] == "complete" and kept(rig, row) == body and row[0] == len(body)


def rss_kib(pid):
    return int(subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],
                              capture_output=True, text=True, check=True).stdout.strip() or 0)


def test_gateway_memory_does_not_grow_with_the_body(rig):
    fetch(rig, "/length/" + str(8 * MIB))  # warm up allocations and the writer
    baseline = rss_kib(rig.proxy.pid)
    peak, done = [baseline], threading.Event()

    def sample():
        while not done.is_set():
            peak.append(rss_kib(rig.proxy.pid))
            time.sleep(0.02)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    try:
        status, received, _ = fetch(rig, "/length/" + str(128 * MIB))
    finally:
        done.set()
        sampler.join()
    assert (status, received) == (200, 128 * MIB)
    # Buffering would add 128 MiB or more; streaming stays far below.
    assert max(peak) - baseline < 32 * 1024, (baseline, max(peak))


@pytest.mark.parametrize("chunked", [False, True], ids=["content-length", "chunked"])
def test_large_upload_streams_whole_and_records_a_marked_prefix(rig, chunked):
    path, size = f"/upload/large-{chunked}", 5 * MIB
    status, seen = upload(rig, path, size, chunked=chunked)
    assert status == 200
    assert seen["size"] == size and seen["sha256"] == hashlib.sha256(payload(size)).hexdigest()
    # The UA marker still applied, although the headers left before the body.
    assert seen["user_agent"] == "uploader/1 CyberAgent"
    row = recorded(rig, path, "req")
    assert row[0] == size and row[1] == "truncated"
    assert kept(rig, row) == payload(LIMIT)


def test_small_upload_is_recorded_whole(rig):
    status, seen = upload(rig, "/upload/small", 2000)
    assert status == 200 and seen["size"] == 2000
    row = recorded(rig, "/upload/small", "req")
    assert row[0] == 2000 and row[1] == "complete" and kept(rig, row) == payload(2000)


def test_gateway_memory_does_not_grow_with_the_upload(rig):
    upload(rig, "/upload/warm", 8 * MIB)
    baseline = rss_kib(rig.proxy.pid)
    peak, done = [baseline], threading.Event()

    def sample():
        while not done.is_set():
            peak.append(rss_kib(rig.proxy.pid))
            time.sleep(0.02)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    try:
        status, seen = upload(rig, "/upload/huge", 128 * MIB, chunked=True)
    finally:
        done.set()
        sampler.join()
    assert status == 200 and seen["size"] == 128 * MIB
    assert max(peak) - baseline < 32 * 1024, (baseline, max(peak))


# ---- identity responses: masked, and held only up to the limit --------------

SMALL, BIG = 1024, 4 * LIMIT


def reflected(path, cookie):
    # Reflects the request Cookie so masking is observable in the body.
    return (cookie + "\n").encode() + b"x" * (BIG if path.startswith("/big") else SMALL)


class Reflecting(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = reflected(self.path, self.headers.get("Cookie", ""))
        self.send_response_only(200)
        self.send_header("Content-Type", "application/octet-stream")
        if self.path.endswith("-chunked"):
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for start in range(0, len(body), 16 * 1024):
                part = body[start:start + 16 * 1024]
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def identity_rig(tmp_path_factory):
    directory = tmp_path_factory.mktemp("identity-bodies")
    traffic = directory / "traffic"
    traffic.mkdir()
    (traffic / "_control.json").write_text(
        json.dumps({"ip_to_project": {"127.0.0.1": IDENTITY_PROJECT}}))
    token_file = directory / "gateway-token"
    token_file.write_text(GATEWAY_TOKEN + "\n")
    with ExitStack() as cleanup:
        # A killed flow breaks the origin's write; that is expected.
        target = serve(Reflecting, cleanup, handle_error=lambda *args: None)
        site = f"http://127.0.0.1:{target.server_port}"
        dispatcher = serve(Dispatcher, cleanup, calls=[], site=site)
        proxy = cleanup.enter_context(launch_mitmdump(
            directory, directory,
            "--scripts", str(HERE / "identity_injection.py"),
            "--scripts", str(HERE / "traffic_recorder.py"),
            "--set", f"traffic_dir={traffic}",
            "--set", f"stream_body_limit={LIMIT // 1024}k",
            "--set", f"identity_dispatcher_url=http://127.0.0.1:{dispatcher.server_port}",
            "--set", f"identity_token_file={token_file}",
        ))
        yield SimpleNamespace(proxy=proxy, site=site, traffic=traffic)


def test_a_held_identity_body_reaches_the_agent_masked_and_whole(identity_rig):
    rig = identity_rig
    status, headers, body = get(rig, rig.site + "/small-held-chunked", [("X-CyberAgent-Identity", GOOD)])
    assert status == 200
    assert COOKIE_SECRET.encode() not in body and b"<injected-credential>" in body
    assert body.endswith(b"x" * SMALL)
    assert not any(name.lower() == "content-length" for name, _ in headers)
    [(_, resp_head, resp_body)] = identity_recorded(rig, "/small-held-chunked")
    assert bytes(resp_body) == body and "content-length" not in resp_head.lower()


def test_an_identity_body_with_a_large_declared_length_is_refused(identity_rig):
    rig = identity_rig
    try:
        status, _, body = get(rig, rig.site + "/big-refused", [("X-CyberAgent-Identity", GOOD)])
    except (HTTPException, OSError):
        return  # The flow was killed before any body was sent.
    assert COOKIE_SECRET.encode() not in body
    assert len(body) < BIG, (status, len(body))


def test_a_large_chunked_identity_body_is_withheld(identity_rig):
    rig = identity_rig
    status, _, body = get(rig, rig.site + "/big-withheld-chunked", [("X-CyberAgent-Identity", GOOD)])
    assert status == 200 and body == b""
    [(_, _, resp_body)] = identity_recorded(rig, "/big-withheld-chunked")
    assert not resp_body
