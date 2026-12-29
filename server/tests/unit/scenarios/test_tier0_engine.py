"""Unit tests for Tier-0 deterministic engine: RateLimiter, Batch Liveness Prober,
and Passive-to-Active Multi-Identity IDOR Differential Pre-screener."""

from __future__ import annotations

import json
import re

import pytest

from cyber_agent.scenarios.investigation.tier0_engine import (
    BaselineReadRequest,
    ProbeRequest,
    ProbeResponse,
    RateLimiter,
    batch_liveness_probe,
    idor_differential_prescreen,
    is_safe_idor_read_endpoint,
    is_soft_deny_or_empty,
    is_url_in_scope,
    json_key_jaccard,
    redact_headers,
)

SCOPE = {
    "entry_host": "app.target.test",
    "suffixes": ["target.test"],
    "cidrs": ["10.20.0.0/16"],
    "excludes": ["admin-excluded.target.test"],
}


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


# ---------------------------------------------------------------------------
# RateLimiter tests
# ---------------------------------------------------------------------------


def test_rate_limiter_enforces_global_and_per_host_buckets_deterministically():
    clock = FakeClock()
    limiter = RateLimiter(
        global_rate=10.0,
        global_burst=3.0,
        per_host_rate=2.0,
        per_host_burst=2.0,
        clock=clock,
        sleeper=clock.sleep,
    )
    # Host A has burst 2; 3rd immediate acquire fails without consuming global token.
    assert limiter.try_acquire("a.target.test") is True
    assert limiter.try_acquire("a.target.test") is True
    assert limiter.try_acquire("a.target.test") is False
    # Global still has 1 token left for host B (atomic rollback verified).
    assert limiter.try_acquire("b.target.test") is True
    # Now global is exhausted even for a fresh host C.
    assert limiter.try_acquire("c.target.test") is False

    # Blocking acquire sleeps exactly what is needed and succeeds.
    assert limiter.acquire("a.target.test", blocking=True) is True
    assert len(clock.sleeps) == 1
    assert clock.sleeps[0] == pytest.approx(0.5, rel=1e-6)


def test_rate_limiter_rejects_non_positive_config():
    with pytest.raises(ValueError):
        RateLimiter(global_rate=0)
    with pytest.raises(ValueError):
        RateLimiter(global_rate=5, per_host_rate=-1)
    limiter = RateLimiter(global_rate=5)
    with pytest.raises(ValueError):
        limiter.try_acquire("app.target.test", tokens=0)


# ---------------------------------------------------------------------------
# Scope & Redaction helper tests
# ---------------------------------------------------------------------------


def test_scope_check_enforces_allowlist_excludes_and_rejects_userinfo():
    assert is_url_in_scope("https://app.target.test/api/v1/orders", SCOPE) is True
    assert is_url_in_scope("https://api.target.test/health", SCOPE) is True
    assert is_url_in_scope("http://10.20.1.5:8080/status", SCOPE) is True
    assert is_url_in_scope("https://admin-excluded.target.test/secret", SCOPE) is False
    assert is_url_in_scope("https://evil.other.test/api", SCOPE) is False
    assert is_url_in_scope("ftp://app.target.test/file", SCOPE) is False
    assert is_url_in_scope("https://user:pass@app.target.test/api", SCOPE) is False


def test_redact_headers_masks_sensitive_values():
    redacted = redact_headers(
        {
            "Authorization": "Bearer secret-jwt",
            "Cookie": "sid=abc123",
            "X-CyberAgent-Identity": "B",
            "Accept": "application/json",
        }
    )
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["Cookie"] == "[REDACTED]"
    assert redacted["X-CyberAgent-Identity"] == "[REDACTED]"
    assert redacted["Accept"] == "application/json"


# ---------------------------------------------------------------------------
# Batch Liveness Prober tests
# ---------------------------------------------------------------------------


def test_batch_liveness_classifies_endpoints_and_blocks_out_of_scope():
    seen_urls: list[str] = []

    def transport(req: ProbeRequest) -> ProbeResponse:
        seen_urls.append(req.url)
        if req.url.endswith("/alive"):
            return ProbeResponse(status_code=200, body=b"ok")
        if req.url.endswith("/redirect"):
            return ProbeResponse(
                status_code=302,
                headers={"Location": "https://app.target.test/login?token=secret123"},
            )
        if req.url.endswith("/private"):
            return ProbeResponse(status_code=401, body=b"unauthorized")
        if req.url.endswith("/missing"):
            return ProbeResponse(status_code=404, body=b"not found")
        return ProbeResponse(status_code=502, body=b"bad gateway")

    report = batch_liveness_probe(
        [
            "https://app.target.test/alive",
            "https://app.target.test/redirect",
            "https://app.target.test/private",
            "https://app.target.test/missing",
            "https://evil.external.test/steal",
            "https://admin-excluded.target.test/internal",
        ],
        scope_declarations=SCOPE,
        transport=transport,
    )

    assert seen_urls == [
        "https://app.target.test/alive",
        "https://app.target.test/redirect",
        "https://app.target.test/private",
        "https://app.target.test/missing",
    ]
    assert report.probed_count == 4
    assert report.skipped_out_of_scope_count == 2
    by_url = {r.url: r for r in report.results}
    assert by_url["https://app.target.test/alive"].classification == "alive"
    assert by_url["https://app.target.test/redirect"].classification == "redirect"
    # Query string stripped from redirect Location to prevent token leakage.
    assert by_url["https://app.target.test/redirect"].location == "https://app.target.test/login"
    assert by_url["https://app.target.test/private"].classification == "auth_required"
    assert by_url["https://app.target.test/missing"].classification == "not_found"
    assert by_url["https://evil.external.test/steal"].classification == "out_of_scope"
    assert by_url["https://admin-excluded.target.test/internal"].classification == "out_of_scope"

    obs = report.observations()
    assert len(obs) == 6
    assert all("summary" in item and "classification" in item for item in obs)


def test_batch_liveness_clusters_dead_prefix_without_killing_healthy_prefix():
    calls: list[str] = []

    def transport(req: ProbeRequest) -> ProbeResponse:
        calls.append(req.url)
        if "/legacy/" in req.url:
            return ProbeResponse(status_code=502, body=b"<html>502 Bad Gateway</html>")
        return ProbeResponse(status_code=200, body=b'{"ok":true}')

    endpoints = [
        "https://app.target.test/api/health",
        "https://app.target.test/legacy/a",
        "https://app.target.test/legacy/b",
        "https://app.target.test/legacy/c",
        "https://app.target.test/legacy/d",
        "https://app.target.test/legacy/e",
        "https://app.target.test/api/users",
    ]
    report = batch_liveness_probe(
        endpoints,
        scope_declarations=SCOPE,
        transport=transport,
        dead_cluster_threshold=3,
    )

    # /legacy/d and /legacy/e were short-circuited; /api/users still probed!
    assert "https://app.target.test/legacy/d" not in calls
    assert "https://app.target.test/legacy/e" not in calls
    assert "https://app.target.test/api/users" in calls
    assert report.probed_count == 5
    assert report.skipped_cluster_count == 2
    assert "https://app.target.test/legacy" in report.dead_clusters
    by_url = {r.url: r for r in report.results}
    assert by_url["https://app.target.test/legacy/d"].classification == "dead_upstream"
    assert by_url["https://app.target.test/legacy/d"].skipped_by_cluster is True
    assert by_url["https://app.target.test/api/users"].classification == "alive"


def test_batch_liveness_clusters_completely_dead_host_and_stops_hammering():
    calls: list[str] = []

    def transport(req: ProbeRequest) -> ProbeResponse:
        calls.append(req.url)
        return ProbeResponse(status_code=None, error="ConnectError")

    endpoints = [f"https://dead.target.test/path{i}" for i in range(6)]
    report = batch_liveness_probe(
        endpoints,
        scope_declarations=SCOPE,
        transport=transport,
        dead_cluster_threshold=3,
    )

    assert len(calls) == 3
    assert report.probed_count == 3
    assert report.skipped_cluster_count == 3
    assert "https://dead.target.test/*" in report.dead_clusters
    assert all(r.classification == "dead_upstream" for r in report.results)
    assert sum(1 for r in report.results if r.skipped_by_cluster) == 3


def test_batch_liveness_concurrent_workers_respect_rate_limiter():
    clock = FakeClock()
    limiter = RateLimiter(
        global_rate=20.0,
        global_burst=2.0,
        per_host_rate=20.0,
        per_host_burst=2.0,
        clock=clock,
        sleeper=clock.sleep,
    )
    endpoints = [f"https://app.target.test/r/{i}" for i in range(5)]
    report = batch_liveness_probe(
        endpoints,
        scope_declarations=SCOPE,
        transport=lambda req: ProbeResponse(status_code=200, body=b"ok"),
        rate_limiter=limiter,
        max_workers=3,
    )
    assert report.probed_count == 5
    assert all(r.classification == "alive" for r in report.results)


# ---------------------------------------------------------------------------
# IDOR Differential Pre-screener tests
# ---------------------------------------------------------------------------


def test_idor_prescreen_detects_cross_account_and_anon_read_exposure():
    recorded_requests: list[ProbeRequest] = []
    order_body = json.dumps(
        {
            "code": 0,
            "data": {
                "order_id": "ORD-90042",
                "owner_email": "alice@target.test",
                "total_cents": 19900,
                "access_token": "should-never-appear-in-identifiers",
            },
        }
    )

    def transport(req: ProbeRequest) -> ProbeResponse:
        recorded_requests.append(req)
        # Verify Account A raw credentials were stripped before replay!
        lower_headers = {k.lower(): v for k, v in req.headers.items()}
        assert "cookie" not in lower_headers
        assert "authorization" not in lower_headers
        return ProbeResponse(status_code=200, body=order_body)

    report = idor_differential_prescreen(
        [
            BaselineReadRequest(
                url="https://app.target.test/api/v1/orders/ORD-90042",
                method="GET",
                headers={
                    "Cookie": "session=alice-secret-cookie",
                    "Authorization": "Bearer alice-jwt",
                    "Accept": "application/json",
                },
                baseline_status=200,
                baseline_body=order_body,
                endpoint_id="ep_orders",
                traffic_id="tr_001",
            )
        ],
        scope_declarations=SCOPE,
        transport=transport,
    )

    assert len(recorded_requests) == 2
    assert recorded_requests[0].identity == "B"
    assert recorded_requests[1].identity is None
    assert report.circuit_open is False
    assert len(report.candidates) == 2
    # Unauthenticated anon exposure ranks above Account B exposure.
    assert report.candidates[0].replay_identity == "anon"
    assert report.candidates[1].replay_identity == "B"
    assert report.candidates[0].suspicion_score >= report.candidates[1].suspicion_score
    assert report.candidates[0].json_key_jaccard == 1.0
    assert report.candidates[0].length_ratio == 1.0
    assert "ORD-90042" in report.candidates[0].matched_identifiers
    assert "alice@target.test" in report.candidates[0].matched_identifiers
    # Sensitive credential value must never leak into matched_identifiers.
    assert "should-never-appear-in-identifiers" not in report.candidates[0].matched_identifiers


@pytest.mark.parametrize(
    "method, url",
    [
        ("POST", "https://app.target.test/api/v1/orders"),
        ("PUT", "https://app.target.test/api/v1/orders/10042"),
        ("PATCH", "https://app.target.test/api/v1/orders/10042"),
        ("DELETE", "https://app.target.test/api/v1/orders/10042"),
        ("OPTIONS", "https://app.target.test/api/v1/orders/10042"),
        ("GET", "https://app.target.test/api/auth/login"),
        ("GET", "https://app.target.test/api/auth/logout"),
        ("GET", "https://app.target.test/api/user/password"),
        ("GET", "https://app.target.test/api/oauth/token"),
        ("GET", "https://app.target.test/api/orders/delete?id=10042"),
        ("GET", "https://app.target.test/api/profile/update?id=10042"),
        ("GET", "https://app.target.test/api/orders/create?item=1"),
        ("GET", "https://app.target.test/api/wallet/transfer?to=2"),
        ("GET", "https://app.target.test/api/orders/pay?id=10042"),
        ("GET", "https://app.target.test/api/user/resetPassword"),
        ("GET", "https://app.target.test/api/user/deleteAccount"),
    ],
)
def test_idor_prescreen_never_triggers_on_write_or_auth_state_change_endpoints(method, url):
    called = False

    def transport(req: ProbeRequest) -> ProbeResponse:
        nonlocal called
        called = True
        return ProbeResponse(status_code=200, body=b'{"id": 10042}')

    whitelist = [url] if url != "https://app.target.test/api/v1/orders" else []
    report = idor_differential_prescreen(
        [
            BaselineReadRequest(
                url=url,
                method=method,
                baseline_status=200,
                baseline_body='{"id": 10042, "owner": "alice@target.test"}',
            )
        ],
        scope_declarations=SCOPE,
        transport=transport,
        # Even if someone mistakenly whitelists a login/delete path, forbidden paths still block!
        read_only_post_whitelist=whitelist,
    )

    assert called is False
    assert report.probed_count == 0
    assert report.candidates == []
    assert len(report.outcomes) == 1
    assert report.outcomes[0].status == "skipped_write_endpoint"


def test_idor_prescreen_allows_explicit_read_only_post_whitelist():
    calls: list[ProbeRequest] = []
    body = '{"order_id": "ORD-77889", "owner": "alice@target.test"}'

    def transport(req: ProbeRequest) -> ProbeResponse:
        calls.append(req)
        return ProbeResponse(status_code=200, body=body)

    report = idor_differential_prescreen(
        [
            BaselineReadRequest(
                url="https://app.target.test/api/v1/orders/search",
                method="POST",
                body='{"order_id": "ORD-77889"}',
                baseline_status=200,
                baseline_body=body,
            ),
            BaselineReadRequest(
                url="https://app.target.test/api/v1/orders/export",
                method="POST",
                body='{"order_id": "ORD-77889"}',
                baseline_status=200,
                baseline_body=body,
            ),
        ],
        scope_declarations=SCOPE,
        transport=transport,
        read_only_post_whitelist=["/api/v1/orders/search"],
    )

    assert len(calls) == 2
    assert all(req.url.endswith("/orders/search") for req in calls)
    assert report.outcomes[0].status == "probed"
    assert report.outcomes[1].status == "skipped_write_endpoint"
    assert len(report.candidates) == 2


def test_idor_prescreen_regex_post_whitelist():
    ok, _ = is_safe_idor_read_endpoint(
        "POST",
        "https://app.target.test/api/graphql/query",
        read_only_post_whitelist=[re.compile(r"^/api/graphql/query$")],
    )
    assert ok is True


@pytest.mark.parametrize(
    "replay_body",
    [
        '{"code": 403, "msg": "no permission"}',
        '{"code": 401, "message": "Unauthorized", "data": null}',
        '{"success": false, "error": "access denied"}',
        '{"status": "error", "errcode": 40301, "errmsg": "无权限访问"}',
        '{"code": 0, "msg": "ok", "data": null}',
        '{"code": 0, "msg": "ok", "data": []}',
        '{"code": 0, "msg": "ok", "data": {}}',
        "{}",
        "[]",
        "",
    ],
)
def test_idor_prescreen_filters_http_200_soft_denies_and_empty_data(replay_body):
    baseline = '{"code": 0, "data": {"order_id": "ORD-55511", "owner_email": "alice@target.test"}}'
    report = idor_differential_prescreen(
        [
            BaselineReadRequest(
                url="https://app.target.test/api/v1/orders/ORD-55511",
                method="GET",
                baseline_status=200,
                baseline_body=baseline,
            )
        ],
        scope_declarations=SCOPE,
        transport=lambda req: ProbeResponse(status_code=200, body=replay_body),
    )

    assert report.candidates == []
    assert report.outcomes[0].status == "probed"
    assert report.outcomes[0].candidates_found == 0


def test_idor_prescreen_filters_own_account_profile_reflection():
    """GET /api/me returning B's own profile (same schema/length, different IDs) is NOT IDOR."""
    alice_profile = json.dumps(
        {"user_id": "USR-1001", "email": "alice@target.test", "role": "member"}
    )
    bob_profile = json.dumps(
        {"user_id": "USR-2002", "email": "bob@target.test", "role": "member"}
    )

    def transport(req: ProbeRequest) -> ProbeResponse:
        if req.identity == "B":
            return ProbeResponse(status_code=200, body=bob_profile)
        return ProbeResponse(status_code=401, body='{"error": "login required"}')

    report = idor_differential_prescreen(
        [
            BaselineReadRequest(
                url="https://app.target.test/api/v1/me/profile",
                method="GET",
                baseline_status=200,
                baseline_body=alice_profile,
            )
        ],
        scope_declarations=SCOPE,
        transport=transport,
    )
    assert report.candidates == []


def test_idor_prescreen_trips_circuit_breaker_on_consecutive_401_account_b():
    calls: list[ProbeRequest] = []
    baseline = '{"order_id": "ORD-10001", "owner": "alice@target.test"}'

    def transport(req: ProbeRequest) -> ProbeResponse:
        calls.append(req)
        if req.identity == "B":
            return ProbeResponse(status_code=401, body='{"msg": "session expired"}')
        return ProbeResponse(status_code=401, body='{"msg": "unauthorized"}')

    requests = [
        BaselineReadRequest(
            url=f"https://app.target.test/api/v1/orders/ORD-1000{i}",
            method="GET",
            baseline_status=200,
            baseline_body=baseline,
        )
        for i in range(6)
    ]

    report = idor_differential_prescreen(
        requests,
        scope_declarations=SCOPE,
        transport=transport,
        circuit_breaker_threshold=3,
    )

    assert report.circuit_open is True
    assert report.degraded_account == "B"
    assert report.circuit_reason == "http_401_unauthorized"
    # Probe 1: B(401) + anon(401); Probe 2: B(401) + anon(401); Probe 3: B(401) -> trips immediately!
    # Probes 4, 5, 6 MUST NOT hit transport at all.
    b_calls = [c for c in calls if c.identity == "B"]
    assert len(b_calls) == 3
    skipped = [o for o in report.outcomes if o.status == "skipped_circuit_open"]
    assert len(skipped) == 3


def test_idor_prescreen_trips_circuit_breaker_on_403_account_locked_but_not_normal_403():
    baseline = '{"order_id": "ORD-20001", "owner": "alice@target.test"}'
    requests = [
        BaselineReadRequest(
            url=f"https://app.target.test/api/v1/orders/ORD-2000{i}",
            method="GET",
            baseline_status=200,
            baseline_body=baseline,
        )
        for i in range(4)
    ]

    # Case 1: Normal per-object 403 Forbidden (authorization working properly) -> circuit stays closed.
    normal_report = idor_differential_prescreen(
        requests,
        scope_declarations=SCOPE,
        transport=lambda req: ProbeResponse(
            status_code=403, body='{"error": "forbidden for this order"}'
        ),
        circuit_breaker_threshold=3,
    )
    assert normal_report.circuit_open is False
    assert normal_report.probed_count == 8

    # Case 2: 403 Account Locked -> circuit opens after 3 probes and halts 4th!
    locked_calls = []

    def locked_transport(req: ProbeRequest) -> ProbeResponse:
        locked_calls.append(req)
        if req.identity == "B":
            return ProbeResponse(status_code=403, body='{"msg": "Account locked due to policy"}')
        return ProbeResponse(status_code=403, body='{"msg": "forbidden"}')

    locked_report = idor_differential_prescreen(
        requests,
        scope_declarations=SCOPE,
        transport=locked_transport,
        circuit_breaker_threshold=3,
    )
    assert locked_report.circuit_open is True
    assert locked_report.degraded_account == "B"
    assert locked_report.outcomes[-1].status == "skipped_circuit_open"
    assert sum(1 for c in locked_calls if c.identity == "B") == 3


def test_idor_prescreen_blocks_out_of_scope_and_respects_http_portable_flag():
    calls: list[ProbeRequest] = []
    baseline = '{"order_id": "ORD-30001", "owner": "alice@target.test"}'

    def transport(req: ProbeRequest) -> ProbeResponse:
        calls.append(req)
        return ProbeResponse(status_code=200, body=baseline)

    report = idor_differential_prescreen(
        [
            BaselineReadRequest(
                url="https://outside.evil.test/api/v1/orders/ORD-30001",
                method="GET",
                baseline_status=200,
                baseline_body=baseline,
            ),
            BaselineReadRequest(
                url="https://app.target.test/api/v1/orders/ORD-30001",
                method="GET",
                baseline_status=200,
                baseline_body=baseline,
            ),
        ],
        scope_declarations=SCOPE,
        transport=transport,
        account_b_http_portable=False,
    )

    # Out-of-scope blocked; Account B skipped because not http_portable; only anon replayed!
    assert report.outcomes[0].status == "skipped_out_of_scope"
    assert len(calls) == 1
    assert calls[0].url == "https://app.target.test/api/v1/orders/ORD-30001"
    assert calls[0].identity is None
    assert len(report.candidates) == 1
    assert report.candidates[0].replay_identity == "anon"


def test_helpers_jaccard_and_soft_deny():
    assert json_key_jaccard({"a": 1, "b": {"c": 2}}, {"a": 9, "b": {"c": 3}}) == 1.0
    assert json_key_jaccard({"a": 1}, {"x": 2}) == 0.0
    assert is_soft_deny_or_empty(200, '{"code": 403, "msg": "no permission"}')[0] is True
    assert is_soft_deny_or_empty(200, '{"code": 0, "data": {"id": 123}}')[0] is False
