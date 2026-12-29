"""Local-only integration tests; run with:

uv run --no-project --with mitmproxy==11.0.2 --with pytest \
    python -m pytest deploy/images/egress-gateway/test_proxy_integration.py -q

The client trusts mitmproxy's temporary CA; mitmproxy separately trusts the
origin CA. No TLS verification is disabled and no external servers are used.
"""

import ipaddress
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@pytest.fixture(scope="module")
def certificates(tmp_path_factory):
    directory = tmp_path_factory.mktemp("origin-certificates")
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=3))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    contexts = {}
    for name, expires in [("https", now + timedelta(days=1)),
                          ("invalid", now - timedelta(days=1)),
                          ("wrongname", now + timedelta(days=1))]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("other.test"),
            ] if name == "wrongname" else [
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        cert_path = directory / f"{name}.pem"
        key_path = directory / f"{name}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        contexts[name] = context
    return SimpleNamespace(ca=ca_path, contexts=contexts)


class EchoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.requests.append((self.command, self.path, list(self.headers.raw_items()), body))
        if self.path == "/redirect":
            self.send_response_only(307)
            self.send_header("Location", "/echo?redirected=%2F")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response_only(201)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Origin", "unchanged")
        self.send_header("Set-Cookie", "one=1; HttpOnly")
        self.send_header("Set-Cookie", "two=2; SameSite=Strict")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def origins(certificates):
    servers = {}
    with ExitStack() as cleanup:
        for name in ("http", "https", "invalid", "wrongname"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
            cleanup.callback(server.server_close)
            server.requests = []
            if name != "http":
                server.socket = certificates.contexts[name].wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cleanup.callback(thread.join, 5)
            cleanup.callback(server.shutdown)
            scheme = "http" if name == "http" else "https"
            servers[name] = SimpleNamespace(
                url=f"{scheme}://127.0.0.1:{server.server_port}", requests=server.requests,
            )
        yield servers


@contextmanager
def launch_mitmdump(directory, confdir, *args):
    """Run mitmdump on a free local port until it serves; startup failures include its log."""
    # mitmdump cannot report an ephemeral port directly. Reserve a random local
    # port until immediately before launch.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    command = [
        sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
        "--mode", "regular", "--listen-host", "127.0.0.1", "--listen-port", str(port),
        "--scripts", str(Path(__file__).with_name("ua_marker.py").resolve()),
        "--set", f"confdir={confdir}",
        "--set", "ssl_insecure=false", "--set", "upstream_cert=false",
        "--set", "connection_strategy=lazy", "--set", "flow_detail=0",
        *args,
    ]
    log_path = directory / "mitmdump.log"
    with log_path.open("w+") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            ca_path = Path(confdir) / "mitmproxy-ca-cert.pem"
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    pytest.fail(f"mitmdump exited during startup:\n{log_path.read_text()}")
                if ca_path.exists():
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        pass
                time.sleep(0.05)
            else:
                pytest.fail(f"mitmdump did not become ready:\n{log_path.read_text()}")
            yield SimpleNamespace(
                port=port, pid=process.pid,
                context=ssl.create_default_context(cafile=str(ca_path)),
            )
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@pytest.fixture(scope="module")
def proxy(tmp_path_factory, certificates):
    directory = tmp_path_factory.mktemp("mitmproxy")
    with launch_mitmdump(
        directory, directory,
        "--set", f"ssl_verify_upstream_trusted_ca={certificates.ca}",
        "--set", "anticache=false", "--set", "anticomp=false",
    ) as running:
        yield running


def post(proxy, url, headers, body, *, source_address=None):
    target = urlsplit(url)
    source = {"source_address": (source_address, 0)} if source_address else {}
    if target.scheme == "https":
        connection = HTTPSConnection(
            "127.0.0.1", proxy.port, context=proxy.context, timeout=5, **source,
        )
        connection.set_tunnel(target.hostname, target.port)
        request_target = target.path + (f"?{target.query}" if target.query else "")
    else:
        connection = HTTPConnection("127.0.0.1", proxy.port, timeout=5, **source)
        request_target = url
    try:
        # Low-level API deliberately sends no implicit User-Agent.
        connection.putrequest("POST", request_target, skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", target.netloc)
        for name, value in headers:
            connection.putheader(name, value)
        connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        connection.close()


HEADERS = [
    ("Authorization", "Bearer local-test-secret"),
    ("Cookie", "session=local-test; preference=dark"),
    ("Content-Type", "application/octet-stream"),
    ("Accept-Encoding", "gzip, br"),
    ("If-None-Match", '"local-etag"'),
    ("If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT"),
    ("X-Duplicate", "one"),
    ("X-Duplicate", "two"),
]
BODY = b"\x00\xffbinary payload\r\nwith exact bytes"


def assert_echo(result):
    status, headers, body = result
    assert status == 201
    assert headers == [
        ("Content-Type", "application/octet-stream"),
        ("Content-Length", str(len(BODY))),
        ("X-Origin", "unchanged"),
        ("Set-Cookie", "one=1; HttpOnly"),
        ("Set-Cookie", "two=2; SameSite=Strict"),
    ]
    assert body == BODY


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("ua, expected", [
    ("original/1.0", "original/1.0 CyberAgent"),
    (None, "CyberAgent"),
    ("original/1.0 CyberAgent", "original/1.0 CyberAgent"),
])
def test_request_and_response_preserved(proxy, origins, scheme, ua, expected):
    origin = origins[scheme]
    headers = HEADERS + ([] if ua is None else [("User-Agent", ua)])
    assert_echo(post(proxy, origin.url + "/echo?q=%2F", headers, BODY))
    method, path, received, body = origin.requests[-1]
    assert (method, path, body) == ("POST", "/echo?q=%2F", BODY)
    assert [(name, value) for name, value in received if name.lower() != "user-agent"] == [
        ("Host", urlsplit(origin.url).netloc), *HEADERS, ("Content-Length", str(len(BODY))),
    ]
    assert [value for name, value in received if name.lower() == "user-agent"] == [expected]


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_follow_redirect(proxy, origins, scheme):
    origin = origins[scheme]
    start = len(origin.requests)
    headers = HEADERS + [("User-Agent", "redirect-client/1.0")]
    status, response_headers, body = post(proxy, origin.url + "/redirect", headers, BODY)
    assert (status, body) == (307, b"")
    assert response_headers == [("Location", "/echo?redirected=%2F"), ("Content-Length", "0")]
    # Explicitly replay POST for 307, as a redirect-following client does.
    assert_echo(post(proxy, origin.url + dict(response_headers)["Location"], headers, BODY))
    requests = origin.requests[start:]
    assert [request[1] for request in requests] == ["/redirect", "/echo?redirected=%2F"]
    for method, _, received, body in requests:
        assert method == "POST"
        assert body == BODY
        assert [value for name, value in received if name.lower() == "user-agent"] == [
            "redirect-client/1.0 CyberAgent",
        ]


def test_invalid_upstream_certificate_rejected(proxy, origins):
    origin = origins["invalid"]
    status, _, body = post(proxy, origin.url + "/echo", HEADERS, BODY)
    assert status == 502
    assert b"certificate" in body.lower()
    assert origin.requests == []
