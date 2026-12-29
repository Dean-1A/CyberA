"""Unit tests for Phase 1 P1-C2: Zero-Token Passive Signal Tagger."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    select,
)

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import passive_signals

PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32


def _make_exchange(
    *,
    eid: str = "1700000001-00000001",
    url: str = "https://app.test/api/v1/items",
    host: str = "app.test",
    method: str = "GET",
    url_template: str = "/api/v1/items",
    status: int = 200,
    req_head: str = "",
    req_body: bytes = b"",
    resp_head: str = "",
    resp_body: bytes = b"",
    content_type: str = "application/json",
) -> dict:
    if not req_head:
        req_head = f"{method} {url_template} HTTP/1.1\nHost: {host}\n"
    if not resp_head:
        resp_head = f"HTTP/1.1 {status} OK\nContent-Type: {content_type}\n"
    return {
        "id": eid,
        "url": url,
        "host": host,
        "method": method,
        "url_template": url_template,
        "status": status,
        "content_type": content_type,
        "req_head": req_head,
        "req_body": req_body,
        "resp_head": resp_head,
        "resp_body": resp_body,
    }


@pytest.fixture
def db_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    source = t.investigation_passive_signals
    columns = []
    for column in source.c:
        kind = Integer() if column.name == "pk_id" else column.type.as_generic()
        if hasattr(kind, "collation"):
            kind.collation = None
        columns.append(
            Column(column.name, kind, primary_key=column.primary_key, nullable=column.nullable)
        )
    constraints = [
        UniqueConstraint(*[c.name for c in uc.columns], name=uc.name)
        for uc in source.constraints
        if isinstance(uc, UniqueConstraint)
    ]
    Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(engine)
    return engine


def test_scan_hardcoded_secrets_detects_and_redacts_all_secret_values():
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    aliyun_key = "LTAI" + "5t8xYzAbCdEf123456"
    jwt_sec = "super_s3cret_jwt_signing_key_987654321"
    bearer_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sigValue9988776655"
    priv_key_body = "MIIEowIBAAKCAQEAn9fakeKeyMaterial1234567890"
    high_entropy = "a9K2mP7xQ4vR8nL3wZ6yB1cF5hJ0tU"
    body = (
        f'const cfg = {{ aws: "{aws_key}", ak: "{aliyun_key}", '
        f'jwt_secret: "{jwt_sec}", '
        f'auth: "Bearer {bearer_tok}", '
        f'service_token: "{high_entropy}" }};\n'
        f"-----BEGIN RSA PRIVATE KEY-----\n{priv_key_body}\n-----END RSA PRIVATE KEY-----\n"
    ).encode()

    signals = passive_signals.scan_exchange(
        _make_exchange(
            url="https://app.test/static/app.js",
            url_template="/static/app.js",
            content_type="application/javascript",
            resp_body=body,
        )
    )
    secret_signals = [s for s in signals if s["signal_kind"] == "hardcoded_secret"]
    detected_types = {s["details"]["secret_type"] for s in secret_signals}
    assert {"aws_access_key", "aliyun_ak", "private_key", "named_secret", "bearer_token", "high_entropy_secret"} <= detected_types
    assert any(s["severity"] == "critical" and s["details"]["secret_type"] == "private_key" for s in secret_signals)

    # CRITICAL security invariant: zero plaintext secrets in any output field!
    serialized = json.dumps(signals)
    for secret in (aws_key, aliyun_key, jwt_sec, bearer_tok, priv_key_body, high_entropy):
        assert secret not in serialized
    assert "<redacted>" in serialized


def test_scan_hardcoded_secrets_ignores_placeholders_and_auth_headers():
    body = (
        b'{"jwt_secret": "<injected-credential>", "api_key": "<redacted>", '
        b'"client_secret": "${CLIENT_SECRET}", "db_password": "changeme"}'
    )
    resp_head = (
        "HTTP/1.1 200 OK\n"
        "Content-Type: application/json\n"
        "Set-Cookie: session=raw_cookie_secret_value_123456; HttpOnly\n"
        "Authorization: Bearer raw_header_token_1234567890123456\n"
    )
    signals = passive_signals.scan_exchange(
        _make_exchange(resp_head=resp_head, resp_body=body)
    )
    assert [s for s in signals if s["signal_kind"] == "hardcoded_secret"] == []
    serialized = json.dumps(signals)
    assert "raw_cookie_secret_value_123456" not in serialized
    assert "raw_header_token_1234567890123456" not in serialized


@pytest.mark.parametrize(
    ("framework", "payload"),
    [
        (
            "python",
            b'Traceback (most recent call last):\n  File "/srv/app/views.py", line 42, in index\n    raise ValueError("boom")',
        ),
        (
            "java",
            b"java.lang.NullPointerException: missing user\n\tat com.example.UserService.load(UserService.java:88)\n",
        ),
        (
            "spring",
            b"Whitelabel Error Page\norg.springframework.web.HttpRequestMethodNotSupportedException\n\tat org.springframework.web.Dispatcher.doService(Dispatcher.java:101)",
        ),
        (
            "nodejs",
            b"TypeError: Cannot read properties of undefined\n    at Object.handler (/app/routes/orders.js:51:19)\n",
        ),
        (
            "go",
            b"goroutine 17 [running]:\nmain.handleOrder(0xc00012a000)\n\t/src/server/order.go:74 +0x120\n",
        ),
        (
            "php",
            b"Fatal error: Uncaught Error: Call to undefined function foo() in /var/www/html/index.php on line 19\n",
        ),
        (
            "dotnet",
            b"System.Data.SqlClient.SqlException: Invalid column\n   at App.Controllers.OrderController.Get(Int32 id) in C:\\app\\OrderController.cs:line 31",
        ),
    ],
)
def test_scan_stack_traces_across_frameworks(framework, payload):
    signals = passive_signals.scan_exchange(
        _make_exchange(status=500, content_type="text/plain", resp_body=payload)
    )
    traces = [s for s in signals if s["signal_kind"] == "stack_trace"]
    assert len(traces) == 1
    assert traces[0]["details"]["framework"] == framework
    assert traces[0]["severity"] == "medium"


def test_scan_graphql_introspection_schema_and_type():
    schema_body = json.dumps(
        {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "types": [{"name": "User"}, {"name": "Order"}],
                }
            }
        }
    ).encode()
    signals = passive_signals.scan_exchange(
        _make_exchange(
            url="https://app.test/graphql",
            url_template="/graphql",
            method="POST",
            resp_body=schema_body,
        )
    )
    gql = [s for s in signals if s["signal_kind"] == "graphql_introspection"]
    assert len(gql) == 1
    assert gql[0]["details"]["has_schema"] is True
    assert gql[0]["details"]["type_count"] == 2

    type_body = json.dumps(
        {"data": {"__type": {"name": "Admin", "fields": [{"name": "secret"}]}}}
    ).encode()
    type_signals = passive_signals.scan_exchange(
        _make_exchange(url="https://app.test/graphql", url_template="/graphql", resp_body=type_body)
    )
    assert any(
        s["signal_kind"] == "graphql_introspection" and s["details"]["has_type"]
        for s in type_signals
    )

    normal_signals = passive_signals.scan_exchange(
        _make_exchange(resp_body=b'{"data": {"user": {"id": 1}}}')
    )
    assert not any(s["signal_kind"] == "graphql_introspection" for s in normal_signals)


def test_scan_permissive_cors_variants():
    # Wildcard + credentials -> high
    s1 = passive_signals.scan_exchange(
        _make_exchange(
            resp_head=(
                "HTTP/1.1 200 OK\nContent-Type: application/json\n"
                "Access-Control-Allow-Origin: *\n"
                "Access-Control-Allow-Credentials: true\n"
            )
        )
    )
    cors1 = [s for s in s1 if s["signal_kind"] == "permissive_cors"]
    assert len(cors1) == 1
    assert cors1[0]["severity"] == "high"
    assert cors1[0]["details"]["reason"] == "wildcard_with_credentials"

    # Reflected arbitrary origin with credentials -> high
    s2 = passive_signals.scan_exchange(
        _make_exchange(
            req_head="GET /api/me HTTP/1.1\nHost: app.test\nOrigin: https://evil.attacker\n",
            resp_head=(
                "HTTP/1.1 200 OK\nContent-Type: application/json\n"
                "Access-Control-Allow-Origin: https://evil.attacker\n"
                "Access-Control-Allow-Credentials: true\n"
            ),
        )
    )
    cors2 = [s for s in s2 if s["signal_kind"] == "permissive_cors"]
    assert len(cors2) == 1
    assert cors2[0]["severity"] == "high"
    assert cors2[0]["details"]["reason"] == "reflected_origin_with_credentials"

    # Reflected arbitrary origin without credentials -> medium
    s3 = passive_signals.scan_exchange(
        _make_exchange(
            req_head="GET /api/me HTTP/1.1\nHost: app.test\nOrigin: https://evil.attacker\n",
            resp_head=(
                "HTTP/1.1 200 OK\nContent-Type: application/json\n"
                "Access-Control-Allow-Origin: https://evil.attacker\n"
            ),
        )
    )
    cors3 = [s for s in s3 if s["signal_kind"] == "permissive_cors"]
    assert len(cors3) == 1
    assert cors3[0]["severity"] == "medium"

    # Same-origin reflection -> NOT flagged
    s4 = passive_signals.scan_exchange(
        _make_exchange(
            req_head="GET /api/me HTTP/1.1\nHost: app.test\nOrigin: https://app.test\n",
            resp_head=(
                "HTTP/1.1 200 OK\nContent-Type: application/json\n"
                "Access-Control-Allow-Origin: https://app.test\n"
                "Access-Control-Allow-Credentials: true\n"
            ),
        )
    )
    assert not any(s["signal_kind"] == "permissive_cors" for s in s4)


def test_scan_reflection_html_json_and_excludes_sensitive_params():
    # Unencoded HTML reflection with special chars -> high
    s_html = passive_signals.scan_exchange(
        _make_exchange(
            url='https://app.test/search?q=<img/src=x>&password=MyRawPassword123',
            url_template="/search",
            content_type="text/html; charset=utf-8",
            resp_body=b"<h1>Results for <img/src=x> and MyRawPassword123</h1>",
        )
    )
    refl = [s for s in s_html if s["signal_kind"] == "reflection"]
    assert len(refl) == 1
    assert refl[0]["details"]["param_name"] == "q"
    assert refl[0]["severity"] == "high"
    assert refl[0]["details"]["unencoded_special_chars"] is True
    # Password param must NEVER be scanned or stored in reflection signals
    assert "MyRawPassword123" not in json.dumps(s_html)

    # JSON body parameter reflected unencoded in JSON response
    s_json = passive_signals.scan_exchange(
        _make_exchange(
            url="https://app.test/api/echo",
            url_template="/api/echo",
            method="POST",
            req_head="POST /api/echo HTTP/1.1\nHost: app.test\nContent-Type: application/json\n",
            req_body=b'{"profile":{"nickname":"cyber_probe_marker"}}',
            content_type="application/json",
            resp_body=b'{"status":"ok","echo":"cyber_probe_marker"}',
        )
    )
    refl_json = [s for s in s_json if s["signal_kind"] == "reflection"]
    assert len(refl_json) == 1
    assert refl_json[0]["details"]["param_name"] == "profile.nickname"
    assert refl_json[0]["details"]["content_kind"] == "json"


def test_scan_version_fingerprint_and_sensitive_comment():
    resp_head = (
        "HTTP/1.1 200 OK\n"
        "Content-Type: text/html\n"
        "Server: nginx/1.22.1\n"
        "X-Powered-By: PHP/8.1.12\n"
    )
    resp_body = (
        b"<html><body>\n"
        b"<!-- TODO: disable /admin/internal debug endpoint; temporary password='TempPassValue999!' -->\n"
        b"<p>Welcome</p>\n"
        b"</body></html>"
    )
    signals = passive_signals.scan_exchange(
        _make_exchange(
            url="https://app.test/",
            url_template="/",
            content_type="text/html",
            resp_head=resp_head,
            resp_body=resp_body,
        )
    )
    fp_sigs = [s for s in signals if s["signal_kind"] == "version_fingerprint"]
    banners = {s["details"]["banner"] for s in fp_sigs}
    assert {"nginx/1.22.1", "PHP/8.1.12"} <= banners

    comments = [s for s in signals if s["signal_kind"] == "sensitive_comment"]
    assert len(comments) == 1
    assert comments[0]["severity"] == "medium"
    assert "TempPassValue999!" not in json.dumps(comments)

    # JS comment scanning ignores https:// URLs while catching // TODO internal comments
    js_signals = passive_signals.scan_exchange(
        _make_exchange(
            url="https://app.test/app.js",
            url_template="/app.js",
            content_type="application/javascript",
            resp_body=(
                b'const endpoint = "https://app.test/public";\n'
                b"  // FIXME: internal debug bypass flag for staging\n"
            ),
        )
    )
    js_comments = [s for s in js_signals if s["signal_kind"] == "sensitive_comment"]
    assert len(js_comments) == 1
    assert js_comments[0]["details"]["comment_kind"] == "js_line"


def test_record_signals_deduplicates_and_lists_sorted_by_severity(db_engine):
    ex1 = _make_exchange(
        eid="1700000010-0000000a",
        resp_head=(
            "HTTP/1.1 500 Internal Server Error\n"
            "Content-Type: text/plain\n"
            "Server: Werkzeug/2.3.7\n"
            "Access-Control-Allow-Origin: *\n"
            "Access-Control-Allow-Credentials: true\n"
        ),
        resp_body=(
            b'Traceback (most recent call last):\n  File "/app/main.py", line 10, in run\n'
            b"-----BEGIN PRIVATE KEY-----\nMIIFakeData1234567890\n-----END PRIVATE KEY-----\n"
        ),
        status=500,
        content_type="text/plain",
    )
    sigs = passive_signals.scan_exchange(ex1)
    assert len(sigs) >= 4

    with db_engine.begin() as conn:
        first_insert = passive_signals.record_signals(
            conn, PROJECT_A, sigs, asset_id="a_endpoint_1"
        )
        assert len(first_insert) == len(sigs)

        # Re-recording the exact same signals (even with a different traffic_id) must deduplicate!
        dup_batch = [{**s, "traffic_id": "1700000011-0000000b"} for s in sigs]
        second_insert = passive_signals.record_signals(
            conn, PROJECT_A, dup_batch, asset_id="a_endpoint_1"
        )
        assert second_insert == []

        # Recording into a different project succeeds independently.
        other_proj = passive_signals.record_signals(
            conn, PROJECT_B, sigs[:1], asset_id="a_endpoint_b"
        )
        assert len(other_proj) == 1

        listed_a = passive_signals.list_signals(conn, PROJECT_A, limit=20)
        assert len(listed_a) == len(sigs)
        # Sorted from most severe (critical) to least severe (low/info)
        ranks = [passive_signals.SEVERITY_RANK[s["severity"]] for s in listed_a]
        assert ranks == sorted(ranks)
        assert listed_a[0]["severity"] == "critical"

        # Filter by asset_id
        assert len(passive_signals.list_signals(conn, PROJECT_A, asset_id="a_endpoint_1")) == len(sigs)
        assert passive_signals.list_signals(conn, PROJECT_A, asset_id="a_other") == []

        # Verify raw DB table has no plaintext key material
        rows = conn.execute(select(t.investigation_passive_signals)).mappings().all()
        assert "MIIFakeData1234567890" not in json.dumps([dict(r) for r in rows], default=str)
