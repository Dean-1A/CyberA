"""Tier-0 deterministic HTTP engine: RateLimiter, Batch Liveness Prober, and
Passive-to-Active Multi-Identity IDOR Differential Pre-screener.

Design invariants:
- Purely deterministic, zero-LLM execution for high-throughput pre-screening.
- Strict ``in_scope`` allowlist enforcement prior to every outbound request.
- Strict read-only guardrails on differential IDOR replay (never replays mutating
  methods or auth/state-changing paths).
- Account-degradation circuit breaker halts differential probing immediately when
  test accounts show consecutive session-expired/locked signals.
- Raw credentials, cookies, tokens, and Authorization headers are never persisted
  into liveness observations or IDOR candidate leads.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

from cyber_agent.scenarios.investigation.assets.scope import IN_SCOPE, judge_host

ScopeCheck = Mapping[str, Any] | Callable[[str], bool]

# Headers stripped before replay and always redacted before persistence.
_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-auth-token",
        "x-api-key",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "x-cyberagent-identity",
    }
)

# Forbidden path tokens for IDOR differential replay (always skipped as write/auth/state-change).
_FORBIDDEN_ACTION_TOKENS: frozenset[str] = frozenset(
    {
        "login",
        "logout",
        "signin",
        "signout",
        "register",
        "signup",
        "password",
        "passwd",
        "token",
        "oauth",
        "delete",
        "remove",
        "destroy",
        "update",
        "edit",
        "modify",
        "create",
        "transfer",
        "pay",
        "withdraw",
        "checkout",
        "refund",
        "revoke",
    }
)

_ALLOWED_READ_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
_DEAD_UPSTREAM_STATUSES: frozenset[int] = frozenset({502, 503, 504})
_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_AUTH_REQUIRED_STATUSES: frozenset[int] = frozenset({401, 403})
_NOT_FOUND_STATUSES: frozenset[int] = frozenset({404, 410})

_DEGRADATION_KEYWORDS: tuple[str, ...] = (
    "session expired",
    "session_expired",
    "token expired",
    "token_expired",
    "invalid token",
    "invalid_token",
    "invalid session",
    "account locked",
    "account_locked",
    "account disabled",
    "account suspended",
    "user locked",
    "login required",
    "please login",
    "please log in",
    "re-login",
    "relogin",
    "not logged in",
    "unauthenticated",
    "authentication required",
    "banned",
    "too many requests",
    "登录已过期",
    "会话过期",
    "会话已过期",
    "账号已锁定",
    "账户已锁定",
    "账号被禁用",
    "请重新登录",
    "未登录",
)

_SOFT_DENY_CODES: frozenset[int] = frozenset(
    {401, 403, 404, 4010, 4030, 40100, 40300, 40301, 10401, 10403, -1}
)

_SOFT_DENY_STATUS_WORDS: frozenset[str] = frozenset(
    {"error", "fail", "failed", "denied", "forbidden", "unauthorized", "reject", "rejected"}
)

_SOFT_DENY_MESSAGE_KEYWORDS: tuple[str, ...] = (
    "no permission",
    "permission denied",
    "access denied",
    "forbidden",
    "unauthorized",
    "unauthenticated",
    "not authorized",
    "not allowed",
    "not permitted",
    "not found",
    "does not exist",
    "invalid token",
    "session expired",
    "login required",
    "无权限",
    "无权访问",
    "权限不足",
    "禁止访问",
    "未授权",
    "未登录",
    "请登录",
    "不存在",
    "拒绝访问",
)

_IDENTIFIER_KEY_HINTS: tuple[str, ...] = (
    "id",
    "uuid",
    "guid",
    "email",
    "mail",
    "phone",
    "mobile",
    "tel",
    "username",
    "user_name",
    "account",
    "owner",
    "order_no",
    "order_number",
    "invoice",
    "ticket",
    "ssn",
    "card",
    "address",
    "real_name",
    "realname",
    "nickname",
    "tenant",
    "org_id",
    "member_id",
    "customer",
)

_CREDENTIAL_KEY_HINTS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "jwt",
    "session",
    "api_key",
    "apikey",
    "private_key",
    "credential",
)

_GENERIC_VALUES: frozenset[str] = frozenset(
    {
        "",
        "0",
        "1",
        "2",
        "true",
        "false",
        "null",
        "none",
        "ok",
        "success",
        "error",
        "fail",
        "active",
        "enabled",
        "disabled",
        "public",
        "default",
        "user",
        "admin",
        "guest",
    }
)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_PREFIXED_ID_RE = re.compile(r"^[a-z]{2,8}[-_][a-z0-9]{3,}$", re.IGNORECASE)
_NUMERIC_ID_RE = re.compile(r"^\d{3,}$")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_PATH_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


# ---------------------------------------------------------------------------
# Rate Limiter (Deterministic Token Bucket)
# ---------------------------------------------------------------------------


@dataclass
class _Bucket:
    rate: float
    burst: float
    tokens: float
    last_refill: float

    def refill(self, now: float) -> None:
        if now > self.last_refill:
            elapsed = now - self.last_refill
            self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
            self.last_refill = now

    def wait_needed(self, cost: float, now: float) -> float:
        self.refill(now)
        if self.tokens + 1e-9 >= cost:
            return 0.0
        return (cost - self.tokens) / self.rate


class RateLimiter:
    """Thread-safe deterministic TokenBucket supporting global + per-host limits."""

    def __init__(
        self,
        *,
        global_rate: float = 10.0,
        global_burst: float | None = None,
        per_host_rate: float | None = None,
        per_host_burst: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if global_rate <= 0:
            raise ValueError("global_rate must be positive")
        resolved_global_burst = (
            float(global_burst) if global_burst is not None else max(1.0, float(global_rate))
        )
        if resolved_global_burst <= 0:
            raise ValueError("global_burst must be positive")

        resolved_host_rate = (
            float(per_host_rate) if per_host_rate is not None else float(global_rate)
        )
        if resolved_host_rate <= 0:
            raise ValueError("per_host_rate must be positive")
        resolved_host_burst = (
            float(per_host_burst)
            if per_host_burst is not None
            else max(1.0, resolved_host_rate)
        )
        if resolved_host_burst <= 0:
            raise ValueError("per_host_burst must be positive")

        self._clock = clock
        self._sleeper = sleeper
        self._lock = threading.Lock()
        self._per_host_rate = resolved_host_rate
        self._per_host_burst = resolved_host_burst
        now = float(self._clock())
        self._global = _Bucket(
            rate=float(global_rate),
            burst=resolved_global_burst,
            tokens=resolved_global_burst,
            last_refill=now,
        )
        self._hosts: dict[str, _Bucket] = {}

    def _host_bucket(self, host: str, now: float) -> _Bucket:
        key = host.strip().lower()
        bucket = self._hosts.get(key)
        if bucket is None:
            bucket = _Bucket(
                rate=self._per_host_rate,
                burst=self._per_host_burst,
                tokens=self._per_host_burst,
                last_refill=now,
            )
            self._hosts[key] = bucket
        return bucket

    def wait_time(self, host: str | None = None, tokens: float = 1.0) -> float:
        """Return seconds until ``tokens`` are available globally and for ``host``."""
        if tokens <= 0:
            raise ValueError("tokens must be positive")
        with self._lock:
            now = float(self._clock())
            wait = self._global.wait_needed(tokens, now)
            if host:
                host_wait = self._host_bucket(host, now).wait_needed(tokens, now)
                wait = max(wait, host_wait)
            return wait

    def try_acquire(self, host: str | None = None, tokens: float = 1.0) -> bool:
        """Atomically consume ``tokens`` if both global and per-host buckets allow it."""
        if tokens <= 0:
            raise ValueError("tokens must be positive")
        with self._lock:
            now = float(self._clock())
            self._global.refill(now)
            if self._global.tokens + 1e-9 < tokens:
                return False
            host_bucket = self._host_bucket(host, now) if host else None
            if host_bucket is not None:
                host_bucket.refill(now)
                if host_bucket.tokens + 1e-9 < tokens:
                    return False
            self._global.tokens = max(0.0, self._global.tokens - tokens)
            if host_bucket is not None:
                host_bucket.tokens = max(0.0, host_bucket.tokens - tokens)
            return True

    def acquire(
        self,
        host: str | None = None,
        tokens: float = 1.0,
        *,
        blocking: bool = True,
    ) -> bool:
        """Acquire ``tokens``, sleeping via ``sleeper`` if ``blocking=True``."""
        if not blocking:
            return self.try_acquire(host, tokens)
        while True:
            with self._lock:
                now = float(self._clock())
                g_wait = self._global.wait_needed(tokens, now)
                host_bucket = self._host_bucket(host, now) if host else None
                h_wait = host_bucket.wait_needed(tokens, now) if host_bucket else 0.0
                wait = max(g_wait, h_wait)
                if wait <= 0.0:
                    self._global.tokens = max(0.0, self._global.tokens - tokens)
                    if host_bucket is not None:
                        host_bucket.tokens = max(0.0, host_bucket.tokens - tokens)
                    return True
            self._sleeper(wait)


# ---------------------------------------------------------------------------
# Transport & Scope Helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProbeRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | str | None = None
    identity: str | None = None


@dataclass(frozen=True)
class ProbeResponse:
    status_code: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | str = b""
    error: str | None = None
    elapsed_ms: float = 0.0
    final_url: str | None = None

    @property
    def body_bytes(self) -> bytes:
        if isinstance(self.body, bytes):
            return self.body
        return self.body.encode("utf-8", errors="replace")

    @property
    def body_text(self) -> str:
        if isinstance(self.body, str):
            return self.body
        return self.body.decode("utf-8", errors="replace")

    @property
    def content_length(self) -> int:
        return len(self.body_bytes)


Transport = Callable[[ProbeRequest], ProbeResponse]


def redact_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Return a copy of headers with credential/session values redacted."""
    if not headers:
        return {}
    redacted: dict[str, str] = {}
    for key, value in headers.items():
        if key.strip().lower() in _SENSITIVE_HEADERS:
            redacted[str(key)] = "[REDACTED]"
        else:
            redacted[str(key)] = str(value)
    return redacted


def strip_credential_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Remove all authentication/session/identity headers prior to replay."""
    if not headers:
        return {}
    return {
        str(k): str(v)
        for k, v in headers.items()
        if k.strip().lower() not in _SENSITIVE_HEADERS
    }


def _normalize_declarations(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "entry_host": (raw.get("entry_host") or "").strip().lower() or None,
        "suffixes": [str(s).strip().lower().rstrip(".") for s in (raw.get("suffixes") or ()) if s],
        "cidrs": [str(c).strip() for c in (raw.get("cidrs") or ()) if c],
        "excludes": [str(e).strip().lower().rstrip(".") for e in (raw.get("excludes") or ()) if e],
    }


def _extract_url_host(url: str) -> tuple[str | None, str | None, str | None]:
    """Return ``(origin, host, host_kind)`` or ``(None, None, None)`` if invalid."""
    if not isinstance(url, str) or not url.strip():
        return None, None, None
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None, None, None
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None, None, None
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return None, None, None
    host = parts.hostname
    if not host:
        return None, None, None
    try:
        ipaddress.ip_address(host)
        host_kind = "ip"
    except ValueError:
        host_kind = "domain"
    origin = f"{scheme}://{parts.netloc.lower()}"
    return origin, host.lower(), host_kind


def is_url_in_scope(url: str, scope_declarations: ScopeCheck) -> bool:
    """Strictly verify whether ``url`` is authorized under ``scope_declarations``."""
    origin, host, host_kind = _extract_url_host(url)
    if not origin or not host or not host_kind:
        return False
    if callable(scope_declarations):
        return bool(scope_declarations(url))
    declarations = _normalize_declarations(scope_declarations)
    return judge_host(host_kind, host, declarations) == IN_SCOPE


def make_httpx_transport(
    *,
    proxy: str | None = None,
    timeout: float = 5.0,
    follow_redirects: bool = False,
    verify: bool = True,
) -> Transport:
    """Build a default ``httpx``-backed transport (optionally routed through gateway proxy)."""

    def _send(request: ProbeRequest) -> ProbeResponse:
        headers = dict(request.headers)
        if request.identity:
            headers["X-CyberAgent-Identity"] = request.identity
        start = time.monotonic()
        try:
            with httpx.Client(
                proxy=proxy,
                timeout=timeout,
                follow_redirects=follow_redirects,
                verify=verify,
            ) as client:
                resp = client.request(
                    method=request.method,
                    url=request.url,
                    headers=headers,
                    content=request.body,
                )
            elapsed_ms = (time.monotonic() - start) * 1000.0
            return ProbeResponse(
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body=resp.content,
                elapsed_ms=elapsed_ms,
                final_url=str(resp.url),
            )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.monotonic() - start) * 1000.0
            return ProbeResponse(
                status_code=None,
                error=type(exc).__name__,
                elapsed_ms=elapsed_ms,
            )

    return _send


# ---------------------------------------------------------------------------
# Batch Liveness Prober with Dead-Upstream Clustering
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LivenessResult:
    url: str
    method: str
    classification: str  # alive | dead_upstream | redirect | auth_required | not_found | out_of_scope
    status_code: int | None = None
    content_length: int = 0
    location: str | None = None
    error: str | None = None
    cluster_key: str | None = None
    skipped_by_cluster: bool = False
    elapsed_ms: float = 0.0

    def to_observation(self) -> dict[str, Any]:
        """Normalized observation payload ready to record on asset inventory."""
        summary_parts = [f"{self.method} {self.url} -> {self.classification}"]
        if self.status_code is not None:
            summary_parts.append(f"HTTP {self.status_code}")
        if self.skipped_by_cluster:
            summary_parts.append(f"(short-circuited dead cluster {self.cluster_key})")
        elif self.error:
            summary_parts.append(f"({self.error})")
        return {
            "url": self.url,
            "method": self.method,
            "classification": self.classification,
            "status_code": self.status_code,
            "content_length": self.content_length,
            "location": self.location,
            "error": self.error,
            "cluster_key": self.cluster_key,
            "skipped_by_cluster": self.skipped_by_cluster,
            "summary": " ".join(summary_parts),
        }


@dataclass(frozen=True)
class DeadClusterInfo:
    cluster_key: str
    origin: str
    prefix: str | None
    signature: str
    status_code: int | None
    error: str | None
    hit_count: int


@dataclass
class BatchLivenessReport:
    results: list[LivenessResult]
    dead_clusters: dict[str, DeadClusterInfo]
    probed_count: int
    skipped_cluster_count: int
    skipped_out_of_scope_count: int

    def observations(self) -> list[dict[str, Any]]:
        return [item.to_observation() for item in self.results]


def _path_prefix(url: str) -> str:
    path = urlsplit(url).path or "/"
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return "/"
    return f"/{segments[0].lower()}"


def _dead_signature(response: ProbeResponse) -> str | None:
    if response.error:
        return f"err:{response.error.strip().lower()}"
    if response.status_code in _DEAD_UPSTREAM_STATUSES:
        body_digest = hashlib.sha256(response.body_bytes[:1024]).hexdigest()[:12]
        return f"status:{response.status_code}:{body_digest}"
    return None


def _classify_liveness(response: ProbeResponse) -> str:
    if response.error or response.status_code is None or response.status_code in _DEAD_UPSTREAM_STATUSES:
        return "dead_upstream"
    if response.status_code in _REDIRECT_STATUSES:
        return "redirect"
    if response.status_code in _AUTH_REQUIRED_STATUSES:
        return "auth_required"
    if response.status_code in _NOT_FOUND_STATUSES:
        return "not_found"
    return "alive"


def _header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _sanitize_location(location: str | None) -> str | None:
    if not location:
        return None
    parts = urlsplit(location)
    if not parts.query:
        return location
    # Strip query string to prevent accidentally storing OAuth codes/tokens from redirects.
    return f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.scheme else parts.path


def _normalize_probe_spec(
    item: str | Mapping[str, Any], default_method: str
) -> tuple[str, str, dict[str, str]]:
    if isinstance(item, str):
        return default_method.upper(), item.strip(), {}
    url = str(item.get("url") or "").strip()
    method = str(item.get("method") or default_method).upper()
    headers = strip_credential_headers(item.get("headers"))
    return method, url, headers


def batch_liveness_probe(
    endpoints: Iterable[str | Mapping[str, Any]],
    *,
    scope_declarations: ScopeCheck,
    transport: Transport | None = None,
    rate_limiter: RateLimiter | None = None,
    dead_cluster_threshold: int = 3,
    max_workers: int = 1,
    proxy: str | None = None,
    timeout: float = 5.0,
    method: str = "GET",
) -> BatchLivenessReport:
    """Probe candidate endpoints in batch with scope enforcement and dead-upstream clustering.

    Endpoints outside ``scope_declarations`` are never sent to ``transport``.
    When an origin or ``(origin, prefix)`` accumulates ``dead_cluster_threshold``
    consecutive identical 502/503/504/connection-error signatures, that cluster is
    marked dead and all remaining endpoints on it are short-circuited immediately.
    """
    if dead_cluster_threshold < 1:
        raise ValueError("dead_cluster_threshold must be >= 1")
    if max_workers < 1:
        raise ValueError("max_workers must be >= 1")

    send = transport or make_httpx_transport(proxy=proxy, timeout=timeout)
    specs = [_normalize_probe_spec(item, method) for item in endpoints]
    results: list[LivenessResult | None] = [None] * len(specs)

    lock = threading.Lock()
    # Tracks consecutive dead signatures per cluster key -> (signature, count, status, error).
    streaks: dict[str, list[Any]] = {}
    dead_clusters: dict[str, DeadClusterInfo] = {}
    origin_seen_live: set[str] = set()
    counters = {"probed": 0, "skipped_cluster": 0, "skipped_oos": 0}

    def _find_dead_cluster(origin: str, prefix: str) -> DeadClusterInfo | None:
        prefix_key = f"{origin}{prefix}"
        if prefix_key in dead_clusters:
            return dead_clusters[prefix_key]
        origin_key = f"{origin}/*"
        if origin_key in dead_clusters:
            return dead_clusters[origin_key]
        return None

    def _record_outcome(origin: str, prefix: str, response: ProbeResponse) -> str | None:
        sig = _dead_signature(response)
        prefix_key = f"{origin}{prefix}"
        origin_key = f"{origin}/*"
        if sig is None:
            origin_seen_live.add(origin)
            streaks.pop(prefix_key, None)
            streaks.pop(origin_key, None)
            return None

        # Always track prefix-level dead upstream clustering.
        prefix_state = streaks.get(prefix_key)
        if prefix_state and prefix_state[0] == sig:
            prefix_state[1] += 1
        else:
            prefix_state = [sig, 1, response.status_code, response.error]
            streaks[prefix_key] = prefix_state
        if prefix_state[1] >= dead_cluster_threshold and prefix_key not in dead_clusters:
            dead_clusters[prefix_key] = DeadClusterInfo(
                cluster_key=prefix_key,
                origin=origin,
                prefix=prefix,
                signature=sig,
                status_code=response.status_code,
                error=response.error,
                hit_count=prefix_state[1],
            )

        # Track origin-wide dead upstream clustering when no live response has been seen on origin.
        if origin not in origin_seen_live:
            origin_state = streaks.get(origin_key)
            if origin_state and origin_state[0] == sig:
                origin_state[1] += 1
            else:
                origin_state = [sig, 1, response.status_code, response.error]
                streaks[origin_key] = origin_state
            if origin_state[1] >= dead_cluster_threshold and origin_key not in dead_clusters:
                dead_clusters[origin_key] = DeadClusterInfo(
                    cluster_key=origin_key,
                    origin=origin,
                    prefix=None,
                    signature=sig,
                    status_code=response.status_code,
                    error=response.error,
                    hit_count=origin_state[1],
                )
                return origin_key

        return prefix_key if prefix_key in dead_clusters else None

    def _probe_one(index: int, req_method: str, url: str, headers: dict[str, str]) -> None:
        if not is_url_in_scope(url, scope_declarations):
            with lock:
                counters["skipped_oos"] += 1
            results[index] = LivenessResult(
                url=url,
                method=req_method,
                classification="out_of_scope",
            )
            return

        origin, host, _ = _extract_url_host(url)
        assert origin is not None and host is not None
        prefix = _path_prefix(url)

        with lock:
            dead = _find_dead_cluster(origin, prefix)
            if dead is not None:
                counters["skipped_cluster"] += 1
                results[index] = LivenessResult(
                    url=url,
                    method=req_method,
                    classification="dead_upstream",
                    status_code=dead.status_code,
                    error=dead.error,
                    cluster_key=dead.cluster_key,
                    skipped_by_cluster=True,
                )
                return

        if rate_limiter is not None:
            rate_limiter.acquire(host=host)

        # Re-check after rate-limit wait in case another worker tripped the cluster.
        with lock:
            dead = _find_dead_cluster(origin, prefix)
            if dead is not None:
                counters["skipped_cluster"] += 1
                results[index] = LivenessResult(
                    url=url,
                    method=req_method,
                    classification="dead_upstream",
                    status_code=dead.status_code,
                    error=dead.error,
                    cluster_key=dead.cluster_key,
                    skipped_by_cluster=True,
                )
                return

        response = send(ProbeRequest(method=req_method, url=url, headers=headers))
        classification = _classify_liveness(response)
        location = _sanitize_location(_header_ci(response.headers, "location"))

        with lock:
            counters["probed"] += 1
            cluster_key = _record_outcome(origin, prefix, response)

        results[index] = LivenessResult(
            url=url,
            method=req_method,
            classification=classification,
            status_code=response.status_code,
            content_length=response.content_length,
            location=location,
            error=response.error,
            cluster_key=cluster_key,
            skipped_by_cluster=False,
            elapsed_ms=response.elapsed_ms,
        )

    if max_workers == 1:
        for idx, (req_method, url, headers) in enumerate(specs):
            _probe_one(idx, req_method, url, headers)
    else:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(_probe_one, idx, req_method, url, headers)
                for idx, (req_method, url, headers) in enumerate(specs)
            ]
            for fut in futures:
                fut.result()

    return BatchLivenessReport(
        results=[r for r in results if r is not None],
        dead_clusters=dead_clusters,
        probed_count=counters["probed"],
        skipped_cluster_count=counters["skipped_cluster"],
        skipped_out_of_scope_count=counters["skipped_oos"],
    )


# ---------------------------------------------------------------------------
# Passive-to-Active Multi-Identity IDOR Differential Pre-screener
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BaselineReadRequest:
    """Account A baseline request/response pair eligible for IDOR pre-screening."""

    url: str
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | str | None = None
    baseline_status: int = 200
    baseline_body: bytes | str = ""
    baseline_headers: dict[str, str] = field(default_factory=dict)
    target_identifiers: tuple[str, ...] = ()
    endpoint_id: str | None = None
    traffic_id: str | None = None
    asset_id: str | None = None


@dataclass(frozen=True)
class IdorCandidate:
    url: str
    method: str
    replay_identity: str  # "B" | "anon"
    baseline_status: int
    replay_status: int
    json_key_jaccard: float
    length_ratio: float
    matched_identifiers: tuple[str, ...]
    suspicion_score: float
    reason: str
    endpoint_id: str | None = None
    traffic_id: str | None = None
    asset_id: str | None = None


@dataclass(frozen=True)
class IdorProbeOutcome:
    url: str
    method: str
    status: str  # probed | skipped_write_endpoint | skipped_out_of_scope | skipped_circuit_open | skipped_non_2xx_baseline
    detail: str | None = None
    candidates_found: int = 0


@dataclass
class IdorPrescreenReport:
    candidates: list[IdorCandidate]
    outcomes: list[IdorProbeOutcome]
    circuit_open: bool = False
    circuit_reason: str | None = None
    degraded_account: str | None = None
    probed_count: int = 0


def _path_action_tokens(url: str) -> set[str]:
    path = urlsplit(url).path or ""
    tokens: set[str] = set()
    for segment in path.split("/"):
        if not segment:
            continue
        decamel = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", segment).lower()
        for piece in _PATH_TOKEN_SPLIT_RE.split(decamel):
            if piece:
                tokens.add(piece)
    return tokens


def _matches_post_whitelist(
    url: str,
    whitelist: Sequence[str | re.Pattern[str]] | Callable[[str], bool] | None,
) -> bool:
    if not whitelist:
        return False
    if callable(whitelist):
        return bool(whitelist(url))
    parsed = urlsplit(url)
    normalized_path = (parsed.path or "/").rstrip("/") or "/"
    normalized_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{normalized_path}"
    for rule in whitelist:
        if isinstance(rule, re.Pattern):
            if rule.search(normalized_path) or rule.search(url):
                return True
        elif isinstance(rule, str):
            trimmed = rule.strip()
            if not trimmed:
                continue
            if trimmed.startswith(("http://", "https://")):
                r_parsed = urlsplit(trimmed)
                r_path = (r_parsed.path or "/").rstrip("/") or "/"
                r_url = f"{r_parsed.scheme.lower()}://{r_parsed.netloc.lower()}{r_path}"
                if normalized_url == r_url:
                    return True
            else:
                r_path = trimmed.rstrip("/") or "/"
                if normalized_path == r_path:
                    return True
    return False


def is_safe_idor_read_endpoint(
    method: str,
    url: str,
    *,
    read_only_post_whitelist: Sequence[str | re.Pattern[str]] | Callable[[str], bool] | None = None,
) -> tuple[bool, str | None]:
    """Enforce strict read-only IDOR pre-screening guardrails."""
    upper_method = (method or "").strip().upper()
    # Forbidden auth/state-change paths are ALWAYS rejected, even for GET or whitelisted POST.
    forbidden_hits = _path_action_tokens(url) & _FORBIDDEN_ACTION_TOKENS
    if forbidden_hits:
        hit = sorted(forbidden_hits)[0]
        return False, f"forbidden_state_change_path:{hit}"

    if upper_method in _ALLOWED_READ_METHODS:
        return True, None
    if upper_method == "POST":
        if _matches_post_whitelist(url, read_only_post_whitelist):
            return True, None
        return False, "post_not_in_read_only_whitelist"
    return False, f"mutating_method:{upper_method}"


def _parse_json(text: str) -> Any | None:
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        return None


def _json_key_tree(obj: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            keys.add(path)
            keys.update(_json_key_tree(value, path))
    elif isinstance(obj, list):
        list_prefix = f"{prefix}[]" if prefix else "[]"
        for item in obj[:5]:
            keys.update(_json_key_tree(item, list_prefix))
    return keys


def json_key_jaccard(left: Any, right: Any) -> float:
    """Compute Jaccard similarity between flattened JSON key trees."""
    keys_left = _json_key_tree(left)
    keys_right = _json_key_tree(right)
    if not keys_left or not keys_right:
        return 0.0
    union = keys_left | keys_right
    if not union:
        return 0.0
    return len(keys_left & keys_right) / len(union)


def _is_empty_container(value: Any) -> bool:
    if value is None or value == "":
        return True
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) == 0
    return False


def is_soft_deny_or_empty(
    status_code: int | None,
    body_text: str,
    parsed_json: Any | None = None,
) -> tuple[bool, str | None]:
    """Detect HTTP 200 soft-denies (e.g. ``{"code": 403, "msg": "no permission"}``) and empty payloads."""
    if status_code is None or not (200 <= status_code < 300):
        return True, f"non_2xx_status:{status_code}"

    stripped = body_text.strip()
    if not stripped or stripped.lower() in {"{}", "[]", "null", "none"}:
        return True, "empty_body"

    data = parsed_json if parsed_json is not None else _parse_json(stripped)
    if isinstance(data, Mapping):
        if not data:
            return True, "empty_json_object"
        if data.get("success") is False or data.get("ok") is False:
            return True, "json_success_false"

        for code_key in ("code", "errcode", "errno", "error_code", "status", "status_code"):
            if code_key not in data:
                continue
            val = data[code_key]
            if isinstance(val, bool):
                continue
            if isinstance(val, int) and val in _SOFT_DENY_CODES:
                return True, f"soft_deny_code:{val}"
            if isinstance(val, str):
                low = val.strip().lower()
                if low in _SOFT_DENY_STATUS_WORDS:
                    return True, f"soft_deny_status:{low}"
                if low.lstrip("-").isdigit() and int(low) in _SOFT_DENY_CODES:
                    return True, f"soft_deny_code:{low}"

        for msg_key in ("msg", "message", "error", "errmsg", "detail", "reason", "error_message"):
            msg_val = data.get(msg_key)
            if isinstance(msg_val, str):
                low_msg = msg_val.strip().lower()
                if any(kw in low_msg for kw in _SOFT_DENY_MESSAGE_KEYWORDS):
                    return True, f"soft_deny_message:{msg_key}"

        # Empty data envelope (e.g. {"code": 0, "msg": "ok", "data": null / [] / {}})
        envelope_meta = {
            "code",
            "status",
            "status_code",
            "success",
            "ok",
            "msg",
            "message",
            "errcode",
            "errno",
            "request_id",
            "trace_id",
            "timestamp",
            "total",
            "count",
        }
        data_fields = [k for k in data if k.lower() in {"data", "result", "payload", "items", "records", "list", "rows"}]
        other_substantive = [
            k for k in data if k.lower() not in envelope_meta and k not in data_fields
        ]
        if data_fields and not other_substantive:
            if all(_is_empty_container(data[k]) for k in data_fields):
                return True, "empty_data_envelope"
    elif isinstance(data, list) and len(data) == 0:
        return True, "empty_json_list"
    else:
        low_body = stripped.lower()
        if len(stripped) < 512 and any(kw in low_body for kw in _SOFT_DENY_MESSAGE_KEYWORDS):
            return True, "soft_deny_text"

    return False, None


def _is_credential_key(key: str) -> bool:
    low = key.strip().lower()
    return any(hint in low for hint in _CREDENTIAL_KEY_HINTS)


def _is_identifier_key(key: str) -> bool:
    low = key.strip().lower()
    if _is_credential_key(low):
        return False
    return any(hint == low or low.endswith(f"_{hint}") or hint in low for hint in _IDENTIFIER_KEY_HINTS)


def extract_target_identifiers(
    url: str,
    baseline_json: Any | None,
    explicit_identifiers: Iterable[str] = (),
) -> list[str]:
    """Extract Account A's non-sensitive target object IDs and unique identifying values."""
    seen: list[str] = []

    def _add(raw: Any) -> None:
        if raw is None or isinstance(raw, bool):
            return
        text = str(raw).strip()
        if not text or len(text) < 3 or len(text) > 128:
            return
        if text.lower() in _GENERIC_VALUES:
            return
        if text not in seen:
            seen.append(text)

    for item in explicit_identifiers:
        _add(item)

    parsed = urlsplit(url)
    for segment in parsed.path.split("/"):
        seg = segment.strip()
        if _NUMERIC_ID_RE.match(seg) or _UUID_RE.match(seg) or _PREFIXED_ID_RE.match(seg):
            _add(seg)
    for key, values in parse_qs(parsed.query).items():
        if _is_credential_key(key):
            continue
        for val in values:
            v = val.strip()
            if (
                _is_identifier_key(key)
                or _NUMERIC_ID_RE.match(v)
                or _UUID_RE.match(v)
                or _PREFIXED_ID_RE.match(v)
            ):
                _add(v)

    def _walk(node: Any) -> None:
        if len(seen) >= 24:
            return
        if isinstance(node, Mapping):
            for key, value in node.items():
                if _is_credential_key(str(key)):
                    continue
                if isinstance(value, (str, int)) and _is_identifier_key(str(key)):
                    _add(value)
                elif isinstance(value, (Mapping, list)):
                    _walk(value)
        elif isinstance(node, list):
            for elem in node[:5]:
                _walk(elem)

    if baseline_json is not None:
        _walk(baseline_json)
    return seen


def _is_account_degraded(response: ProbeResponse) -> tuple[bool, str | None]:
    """Detect session-expired / account-locked / auth-degradation signals."""
    if response.status_code == 401:
        return True, "http_401_unauthorized"
    if response.status_code in {423, 429}:
        return True, f"http_{response.status_code}_locked_or_throttled"
    if response.status_code in _REDIRECT_STATUSES:
        loc = (_header_ci(response.headers, "location") or "").lower()
        if any(tok in loc for tok in ("/login", "/signin", "/sso", "/auth")):
            return True, "redirect_to_login"
    if response.status_code == 403:
        www_auth = _header_ci(response.headers, "www-authenticate")
        if www_auth:
            return True, "http_403_www_authenticate"
        low_body = response.body_text[:2048].lower()
        for keyword in _DEGRADATION_KEYWORDS:
            if keyword in low_body:
                return True, f"http_403_degraded:{keyword}"
    return False, None


def _normalize_baseline_request(
    item: BaselineReadRequest | Mapping[str, Any],
) -> BaselineReadRequest:
    if isinstance(item, BaselineReadRequest):
        return item
    raw_ids = item.get("target_identifiers") or ()
    return BaselineReadRequest(
        url=str(item.get("url") or "").strip(),
        method=str(item.get("method") or "GET").upper(),
        headers=dict(item.get("headers") or {}),
        body=item.get("body"),
        baseline_status=int(item.get("baseline_status", 200)),
        baseline_body=item.get("baseline_body", ""),
        baseline_headers=dict(item.get("baseline_headers") or {}),
        target_identifiers=tuple(str(x) for x in raw_ids),
        endpoint_id=item.get("endpoint_id"),
        traffic_id=item.get("traffic_id"),
        asset_id=item.get("asset_id"),
    )


def _baseline_text(body: bytes | str) -> str:
    if isinstance(body, str):
        return body
    return body.decode("utf-8", errors="replace")


def idor_differential_prescreen(
    baseline_requests: Iterable[BaselineReadRequest | Mapping[str, Any]],
    *,
    scope_declarations: ScopeCheck,
    transport: Transport | None = None,
    rate_limiter: RateLimiter | None = None,
    read_only_post_whitelist: Sequence[str | re.Pattern[str]] | Callable[[str], bool] | None = None,
    account_b_identity: str | None = "B",
    account_b_http_portable: bool = True,
    verify_account_a: bool = False,
    account_a_identity: str = "A",
    circuit_breaker_threshold: int = 3,
    min_suspicion_score: float = 0.50,
    proxy: str | None = None,
    timeout: float = 5.0,
) -> IdorPrescreenReport:
    """Replay Account A's baseline read requests as Account B and ``anon`` to pre-screen IDOR leads.

    Safety guardrails (non-negotiable):
    1. Only idempotent read requests (``GET``, ``HEAD``, or explicitly whitelisted
       ``POST``) are eligible; mutating methods and auth/state-change paths are
       always skipped (``skipped_write_endpoint``).
    2. Strict ``in_scope`` check before every replay.
    3. Rate-limit bucket enforcement before every outbound call.
    4. Account-degradation circuit breaker trips after ``circuit_breaker_threshold``
       consecutive session-expired/locked responses on Account B or Account A and
       halts all remaining differential probes.
    """
    if circuit_breaker_threshold < 1:
        raise ValueError("circuit_breaker_threshold must be >= 1")

    send = transport or make_httpx_transport(proxy=proxy, timeout=timeout)
    items = [_normalize_baseline_request(item) for item in baseline_requests]

    candidates: list[IdorCandidate] = []
    outcomes: list[IdorProbeOutcome] = []
    degradation_streaks: dict[str, int] = {"A": 0, "B": 0}
    circuit_open = False
    circuit_reason: str | None = None
    degraded_account: str | None = None
    probed_count = 0

    for item in items:
        if circuit_open:
            outcomes.append(
                IdorProbeOutcome(
                    url=item.url,
                    method=item.method,
                    status="skipped_circuit_open",
                    detail=circuit_reason,
                )
            )
            continue

        safe, unsafe_reason = is_safe_idor_read_endpoint(
            item.method,
            item.url,
            read_only_post_whitelist=read_only_post_whitelist,
        )
        if not safe:
            outcomes.append(
                IdorProbeOutcome(
                    url=item.url,
                    method=item.method,
                    status="skipped_write_endpoint",
                    detail=unsafe_reason,
                )
            )
            continue

        if not is_url_in_scope(item.url, scope_declarations):
            outcomes.append(
                IdorProbeOutcome(
                    url=item.url,
                    method=item.method,
                    status="skipped_out_of_scope",
                    detail="url_not_in_scope",
                )
            )
            continue

        base_status = item.baseline_status
        base_text = _baseline_text(item.baseline_body)
        _, host, _ = _extract_url_host(item.url)
        assert host is not None
        clean_headers = strip_credential_headers(item.headers)

        if verify_account_a:
            if rate_limiter is not None:
                rate_limiter.acquire(host=host)
            probed_count += 1
            a_resp = send(
                ProbeRequest(
                    method=item.method,
                    url=item.url,
                    headers=clean_headers,
                    body=item.body,
                    identity=account_a_identity,
                )
            )
            a_degraded, a_reason = _is_account_degraded(a_resp)
            if a_degraded or a_resp.status_code == 403:
                degradation_streaks["A"] += 1
                if degradation_streaks["A"] >= circuit_breaker_threshold:
                    circuit_open = True
                    degraded_account = "A"
                    circuit_reason = a_reason or f"account_a_http_{a_resp.status_code}"
                    outcomes.append(
                        IdorProbeOutcome(
                            url=item.url,
                            method=item.method,
                            status="skipped_circuit_open",
                            detail=circuit_reason,
                        )
                    )
                    continue
            else:
                degradation_streaks["A"] = 0
            if a_resp.status_code is not None:
                base_status = a_resp.status_code
                base_text = a_resp.body_text

        base_json = _parse_json(base_text)
        base_empty, base_reason = is_soft_deny_or_empty(base_status, base_text, base_json)
        if base_empty:
            outcomes.append(
                IdorProbeOutcome(
                    url=item.url,
                    method=item.method,
                    status="skipped_non_2xx_baseline",
                    detail=base_reason,
                )
            )
            continue

        target_ids = extract_target_identifiers(
            item.url, base_json, item.target_identifiers
        )
        base_len = len(base_text.encode("utf-8", errors="replace"))

        replays: list[tuple[str, str | None]] = []
        if account_b_identity and account_b_http_portable:
            replays.append(("B", account_b_identity))
        replays.append(("anon", None))

        found_here = 0
        for label, grant in replays:
            if circuit_open:
                break
            if rate_limiter is not None:
                rate_limiter.acquire(host=host)
            probed_count += 1
            resp = send(
                ProbeRequest(
                    method=item.method,
                    url=item.url,
                    headers=clean_headers,
                    body=item.body,
                    identity=grant,
                )
            )

            if label == "B":
                degraded, deg_reason = _is_account_degraded(resp)
                if degraded:
                    degradation_streaks["B"] += 1
                    if degradation_streaks["B"] >= circuit_breaker_threshold:
                        circuit_open = True
                        degraded_account = "B"
                        circuit_reason = deg_reason
                        break
                else:
                    degradation_streaks["B"] = 0

            if resp.error or resp.status_code is None:
                continue

            replay_text = resp.body_text
            replay_json = _parse_json(replay_text)
            soft_denied, _ = is_soft_deny_or_empty(
                resp.status_code, replay_text, replay_json
            )
            if soft_denied:
                continue

            jaccard = (
                json_key_jaccard(base_json, replay_json)
                if base_json is not None and replay_json is not None
                else 0.0
            )
            replay_len = resp.content_length
            max_len = max(base_len, replay_len)
            len_ratio = (min(base_len, replay_len) / max_len) if max_len > 0 else 0.0

            matched = tuple(ident for ident in target_ids if ident in replay_text)
            exact_body_match = (
                base_len >= 32
                and replay_len == base_len
                and hashlib.sha256(base_text.encode("utf-8", errors="replace")).digest()
                == hashlib.sha256(resp.body_bytes).digest()
            )

            # Anti-false-positive gate: if Account A's baseline has target IDs/unique values
            # (e.g. /api/me returning each user's own profile), at least one Account A identifier
            # MUST appear in the replay response.
            if target_ids and not matched:
                continue
            if not target_ids and not exact_body_match:
                continue

            score = 0.0
            if matched:
                score += 0.45 + min(0.10, 0.05 * (len(matched) - 1))
            elif exact_body_match:
                score += 0.45
            if base_json is not None and replay_json is not None:
                score += 0.25 * jaccard
            elif exact_body_match:
                score += 0.20
            score += 0.15 * len_ratio
            if label == "anon":
                score += 0.05
            score = round(min(1.0, score), 4)

            if score < min_suspicion_score:
                continue

            reason_bits = [f"{label} returned HTTP {resp.status_code}"]
            if matched:
                reason_bits.append(f"exposed {len(matched)} Account-A identifier(s)")
            elif exact_body_match:
                reason_bits.append("byte-identical non-empty response")
            if base_json is not None and replay_json is not None:
                reason_bits.append(f"key_jaccard={jaccard:.2f}")
            reason_bits.append(f"len_ratio={len_ratio:.2f}")

            candidates.append(
                IdorCandidate(
                    url=item.url,
                    method=item.method,
                    replay_identity=label,
                    baseline_status=base_status,
                    replay_status=resp.status_code,
                    json_key_jaccard=round(jaccard, 4),
                    length_ratio=round(len_ratio, 4),
                    matched_identifiers=matched,
                    suspicion_score=score,
                    reason="; ".join(reason_bits),
                    endpoint_id=item.endpoint_id,
                    traffic_id=item.traffic_id,
                    asset_id=item.asset_id,
                )
            )
            found_here += 1

        outcomes.append(
            IdorProbeOutcome(
                url=item.url,
                method=item.method,
                status="probed",
                detail=circuit_reason if circuit_open else None,
                candidates_found=found_here,
            )
        )

    candidates.sort(
        key=lambda c: (-c.suspicion_score, 0 if c.replay_identity == "anon" else 1, c.url)
    )
    return IdorPrescreenReport(
        candidates=candidates,
        outcomes=outcomes,
        circuit_open=circuit_open,
        circuit_reason=circuit_reason,
        degraded_account=degraded_account,
        probed_count=probed_count,
    )
