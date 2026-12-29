"""Zero-token deterministic passive signal tagger (Phase 1 P1-C2).

Scans recorded HTTP exchanges (response headers/body and request parameters for
reflection) without spending any LLM tokens, producing deduplicated security
signals persisted to ``investigation_passive_signals``.

Security invariant: never persist raw/plaintext credentials, cookies, tokens,
Authorization headers, or secret values into summaries, details, or fingerprints.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

from sqlalchemy import case, select
from sqlalchemy.dialects.mysql import insert

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import traffic

SIGNALS = t.investigation_passive_signals

MAX_SCAN_BODY_BYTES = 256 * 1024
MAX_SNIPPET_CHARS = 240
MAX_SIGNALS_PER_EXCHANGE = 32
REDACTED = "<redacted>"

SIGNAL_KINDS = (
    "hardcoded_secret",
    "stack_trace",
    "graphql_introspection",
    "permissive_cors",
    "reflection",
    "version_fingerprint",
    "sensitive_comment",
)

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

# Known non-secret placeholders / gateway redaction markers that must never trigger alerts.
_IGNORED_SECRET_VALUES = frozenset(
    {
        "<redacted>",
        "<injected-credential>",
        "redacted",
        "changeme",
        "change_me",
        "placeholder",
        "your_secret_here",
        "your-secret-here",
        "your_api_key",
        "your-api-key",
        "example",
        "example_secret",
        "dummy",
        "dummy_secret",
        "test_secret",
        "undefined",
        "null",
        "none",
        "true",
        "false",
    }
)

_SENSITIVE_PARAM_RE = re.compile(
    r"(?:^|[._\[\]-])(pass(?:word|wd)?|pwd|secret|token|auth(?:orization)?|"
    r"cookie|session(?:id)?|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"cred(?:ential)?s?|jwt|bearer|csrf|xsrf|sign(?:ature)?)(?:$|[._\[\]-])",
    re.IGNORECASE,
)

# Headers whose values are auth/cookies/noise and must never be scanned as leaked hardcoded secrets.
_SKIP_SECRET_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "etag",
        "date",
        "expires",
        "last-modified",
        "content-security-policy",
        "content-security-policy-report-only",
        "link",
        "location",
        "report-to",
        "nel",
        "cf-ray",
        "x-request-id",
        "x-correlation-id",
        "x-trace-id",
        "x-amz-request-id",
        "x-amz-id-2",
        "x-amz-cf-id",
        "strict-transport-security",
        "cache-control",
        "vary",
        "content-type",
        "content-length",
        "server",
        "via",
    }
)

_PUBLIC_SECRET_PREFIXES = (
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "LTAI",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AIza",
    "sk-",
)

# Direct high-confidence secret patterns: (secret_type, severity, regex, group_index)
_DIRECT_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str], int], ...] = (
    (
        "private_key",
        "critical",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"(?:[\s\S]{0,4096}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)?",
        ),
        0,
    ),
    (
        "aws_access_key",
        "high",
        re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        1,
    ),
    (
        "aliyun_ak",
        "high",
        re.compile(r"\b(LTAI[A-Za-z0-9]{12,24})\b"),
        1,
    ),
    (
        "github_token",
        "high",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,})\b"),
        1,
    ),
    (
        "slack_token",
        "high",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        1,
    ),
    (
        "google_api_key",
        "medium",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        1,
    ),
    (
        "api_secret_key",
        "high",
        re.compile(r"\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,})\b"),
        1,
    ),
)

_NAMED_SECRET_RE = re.compile(
    r"""(?i)\b(jwt[_-]?secret|signing[_-]?secret|access[_-]?key[_-]?secret|"""
    r"""secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|"""
    r"""api[_-]?secret|client[_-]?secret|app[_-]?secret|private[_-]?key|"""
    r"""secret[_-]?key|api[_-]?key|db[_-]?password|database[_-]?password|"""
    r"""admin[_-]?password|master[_-]?key)\b["']?\s*[:=]\s*["']([^"'\r\n]{8,256})["']"""
)

_BEARER_IN_BODY_RE = re.compile(
    r"""(?i)["']Bearer\s+([A-Za-z0-9._~+/=-]{16,512})["']"""
)

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)\b([a-z0-9_.-]*(?:secret|token|apikey|api_key|auth_key|credential|passwd|password)[a-z0-9_.-]*)"""
    r"""["']?\s*[:=]\s*["']([A-Za-z0-9+/=._-]{20,256})["']"""
)

_GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)(\b(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|client[_-]?secret|cookie|session(?:id)?)\b["']?\s*[:=]\s*)"""
    r"""(?:(["'])([^"'\r\n]+)\2|([^\s;,"'<>]{4,}))"""
)

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_TEMPLATE_VAR_RE = re.compile(r"^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|%[A-Za-z0-9_]+%)$")

# Framework stack trace detectors: (framework, regex)
_STACK_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "python",
        re.compile(
            r"Traceback \(most recent call last\):[\s\S]{0,1200}?File \"[^\"]+\", line \d+",
        ),
    ),
    (
        "spring",
        re.compile(
            r"(?:Whitelabel Error Page[\s\S]{0,400}?(?:org\.springframework|java\.|trace)|"
            r"org\.springframework\.[A-Za-z0-9_.$]+(?:Exception|Error)[\s\S]{0,400}?\bat\s+[A-Za-z0-9_.$]+\()",
        ),
    ),
    (
        "java",
        re.compile(
            r"(?:(?:java|javax|jakarta)\.[A-Za-z0-9_.$]+(?:Exception|Error)|Caused by:\s+[A-Za-z0-9_.$]+)"
            r"[\s\S]{0,400}?\n\s+at\s+[A-Za-z0-9_.$<>]+\([^)\n]+:\d+\)",
        ),
    ),
    (
        "nodejs",
        re.compile(
            r"\b(?:ReferenceError|TypeError|SyntaxError|RangeError|URIError|Error):[^\n]{0,200}"
            r"\n\s+at\s+(?:[^\n(]+\()?(?:file://)?[^\n)]+\.(?:js|ts|mjs|cjs):\d+:\d+",
        ),
    ),
    (
        "go",
        re.compile(
            r"(?:goroutine\s+\d+\s+\[[^\]]+\]:|panic:\s+[^\n]+)[\s\S]{0,600}?\.go:\d+",
        ),
    ),
    (
        "php",
        re.compile(
            r"(?:(?:Fatal|Parse)\s+error:|Uncaught\s+[A-Za-z0-9_\\]+|Stack trace:)"
            r"[\s\S]{0,400}?(?:#0\s+[^\n]+\.php\(\d+\)|in\s+[^\s]+\.php\s+on\s+line\s+\d+)",
            re.IGNORECASE,
        ),
    ),
    (
        "dotnet",
        re.compile(
            r"(?:System\.[A-Za-z0-9_.]+Exception:[^\n]{0,200}\n\s+at\s+[A-Za-z0-9_.<>]+\(|"
            r"Server Error in '/' Application[\s\S]{0,400}?Stack Trace:)",
        ),
    ),
)

_GQL_SCHEMA_RE = re.compile(
    r"""["']__schema["']\s*:\s*\{[\s\S]{0,300}?["'](?:types|queryType|mutationType)["']"""
)
_GQL_TYPE_RE = re.compile(
    r"""["']__type["']\s*:\s*\{[\s\S]{0,300}?["'](?:fields|kind|name)["']"""
)

_VERSION_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-framework",
    "x-version",
)
_VERSION_NUMBER_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
_BODY_VERSION_RE = re.compile(
    r"\b((?:Apache|nginx|OpenResty|Werkzeug|PHP|Tomcat|Microsoft-IIS|Jetty|Express|"
    r"Laravel|Django|Spring Boot|Gunicorn|uvicorn|Tornado|Caddy|LiteSpeed)"
    r"[/\s(]+v?\d+\.\d+(?:\.\d+)?)",
    re.IGNORECASE,
)

_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]{3,1500}?)-->")
_JS_BLOCK_COMMENT_RE = re.compile(r"/\*([\s\S]{3,1500}?)\*/")
_JS_LINE_COMMENT_RE = re.compile(r"(?:^|[ \t])//([^\r\n]{4,300})", re.MULTILINE)

_SENSITIVE_COMMENT_HIGH_RE = re.compile(
    r"(?i)\b(?:password|passwd|secret|api[_-]?key|private[_-]?key|credential|backdoor|bypass)\b|"
    r"/(?:admin|internal|debug)(?:/|\b)"
)
_SENSITIVE_COMMENT_LOW_RE = re.compile(
    r"(?i)\b(?:todo|fixme|hack|internal|debug|admin|staging|deprecated|token)\b"
)

_REFLECTION_STOPWORDS = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "application/json",
        "text/html",
        "text/plain",
        "utf-8",
        "english",
        "default",
        "active",
        "enabled",
        "disabled",
        "success",
        "error",
        "status",
    }
)
_HTML_SPECIAL_CHARS = frozenset({"<", ">", '"', "'"})


def _field(exchange: Any, name: str, default: Any = None) -> Any:
    if isinstance(exchange, Mapping):
        return exchange.get(name, default)
    return getattr(exchange, name, default)


def _decode_body(raw: bytes | str | None, content_type: str = "") -> str:
    if raw is None or raw == b"" or raw == "":
        return ""
    if isinstance(raw, str):
        return raw[:MAX_SCAN_BODY_BYTES]
    data = bytes(raw)
    if traffic.is_binary(content_type, data):
        return ""
    return data[:MAX_SCAN_BODY_BYTES].decode("utf-8", errors="replace")


def _parse_headers(head: str) -> list[tuple[str, str]]:
    if not head:
        return []
    lines = head.splitlines()
    out: list[tuple[str, str]] = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep:
            continue
        k = name.strip()
        if k:
            out.append((k, value.strip()))
    return out


def _header_first(headers: Sequence[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return None


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder_secret(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    lowered = stripped.lower()
    if lowered in _IGNORED_SECRET_VALUES:
        return True
    if _TEMPLATE_VAR_RE.match(stripped):
        return True
    if REDACTED in lowered or "<injected-credential>" in lowered:
        return True
    if len(set(stripped)) <= 2:
        return True
    if lowered.startswith(("http://", "https://", "mailto:", "data:")):
        return True
    return False


def mask_secret(value: str) -> str:
    """Return a non-recoverable masked descriptor for a detected secret."""
    if not value:
        return REDACTED
    if value.startswith("-----BEGIN "):
        first_line = value.splitlines()[0].strip()
        return f"{first_line} {REDACTED}"
    for prefix in _PUBLIC_SECRET_PREFIXES:
        if value.startswith(prefix):
            return f"{prefix}{REDACTED}:{len(value)}"
    return f"{REDACTED}:{len(value)}"


def redact_sensitive_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub secret values, PEM blocks, Bearer tokens, and auth headers from excerpts."""
    if not text:
        return ""
    cleaned = text
    for secret in sorted(set(extra_secrets), key=len, reverse=True):
        if secret:
            cleaned = cleaned.replace(secret, REDACTED)
    for _, _, pattern, group_idx in _DIRECT_SECRET_PATTERNS:
        def _replace(match: re.Match[str], idx: int = group_idx) -> str:
            target = match.group(idx)
            return match.group(0).replace(target, REDACTED)

        cleaned = pattern.sub(_replace, cleaned)
    cleaned = _NAMED_SECRET_RE.sub(
        lambda m: m.group(0).replace(m.group(2), REDACTED), cleaned
    )
    cleaned = _GENERIC_SECRET_ASSIGN_RE.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(2)}"
            if m.group(2) is not None
            else f"{m.group(1)}{REDACTED}"
        ),
        cleaned,
    )
    cleaned = _BEARER_IN_BODY_RE.sub(
        lambda m: m.group(0).replace(m.group(1), REDACTED), cleaned
    )
    cleaned = re.sub(
        r"(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}",
        rf"\1 {REDACTED}",
        cleaned,
    )
    return cleaned


def _clip_excerpt(text: str, start: int, end: int, extra_secrets: Iterable[str] = ()) -> str:
    window_start = max(0, start - 32)
    window_end = min(len(text), end + 32)
    snippet = text[window_start:window_end]
    snippet = redact_sensitive_text(snippet, extra_secrets=extra_secrets)
    snippet = " ".join(snippet.split())
    if len(snippet) > MAX_SNIPPET_CHARS:
        snippet = snippet[: MAX_SNIPPET_CHARS - 1] + "…"
    return snippet


def _fingerprint(signal_kind: str, *parts: object) -> str:
    payload = json.dumps(
        [signal_kind, *parts], ensure_ascii=True, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _clean_url(url: str) -> str:
    if not url:
        return ""
    parts = urlsplit(url)
    if not parts.scheme or not parts.hostname:
        return url.split("?", 1)[0].split("#", 1)[0][:512]
    host = parts.hostname.lower()
    authority = f"[{host}]" if ":" in host else host
    port = parts.port
    default_port = 443 if parts.scheme.lower() == "https" else 80
    port_suffix = f":{port}" if port is not None and port != default_port else ""
    path = parts.path or "/"
    return f"{parts.scheme.lower()}://{authority}{port_suffix}{path}"[:512]


def _make_signal(
    *,
    traffic_id: str,
    signal_kind: str,
    severity: str,
    fingerprint: str,
    summary: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    return {
        "traffic_id": (traffic_id or "unknown")[:32],
        "signal_kind": signal_kind,
        "severity": severity,
        "fingerprint": fingerprint,
        "summary": summary[:1000],
        "details": details,
    }


def _scan_hardcoded_secrets(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    seen_values: set[str] = set()
    body = ctx["resp_text"]
    host = ctx["host"]
    template = ctx["url_template"]
    clean_url = ctx["clean_url"]
    traffic_id = ctx["traffic_id"]

    def _emit(
        secret_type: str,
        severity: str,
        raw_secret: str,
        *,
        location: str,
        snippet: str,
        field_name: str | None = None,
    ) -> None:
        if _is_placeholder_secret(raw_secret):
            return
        secret_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
        if secret_hash in seen_values:
            return
        seen_values.add(secret_hash)
        masked = mask_secret(raw_secret)
        fp = _fingerprint("hardcoded_secret", host, template, secret_type, secret_hash)
        label_part = f" ({field_name})" if field_name else ""
        details: dict[str, Any] = {
            "secret_type": secret_type,
            "location": location,
            "length": len(raw_secret),
            "redacted_preview": masked,
            "url": clean_url,
            "snippet": snippet,
        }
        if field_name:
            details["field"] = field_name[:64]
        signals.append(
            _make_signal(
                traffic_id=traffic_id,
                signal_kind="hardcoded_secret",
                severity=severity,
                fingerprint=fp,
                summary=(
                    f"响应中疑似泄露硬编码凭据 [{secret_type}]{label_part} "
                    f"@ {clean_url} ({masked})"
                ),
                details=details,
            )
        )

    if body:
        for secret_type, severity, pattern, group_idx in _DIRECT_SECRET_PATTERNS:
            for match in pattern.finditer(body):
                raw_secret = match.group(group_idx)
                snippet = _clip_excerpt(body, match.start(), match.end(), [raw_secret])
                _emit(
                    secret_type,
                    severity,
                    raw_secret,
                    location="response_body",
                    snippet=snippet,
                )

        for match in _NAMED_SECRET_RE.finditer(body):
            field_name, raw_secret = match.group(1), match.group(2)
            snippet = _clip_excerpt(body, match.start(), match.end(), [raw_secret])
            _emit(
                "named_secret",
                "high",
                raw_secret,
                location="response_body",
                snippet=snippet,
                field_name=field_name,
            )

        for match in _BEARER_IN_BODY_RE.finditer(body):
            raw_secret = match.group(1)
            snippet = _clip_excerpt(body, match.start(), match.end(), [raw_secret])
            _emit(
                "bearer_token",
                "high",
                raw_secret,
                location="response_body",
                snippet=snippet,
            )

        for match in _HIGH_ENTROPY_ASSIGN_RE.finditer(body):
            field_name, raw_secret = match.group(1), match.group(2)
            if _UUID_RE.match(raw_secret) or _is_placeholder_secret(raw_secret):
                continue
            has_alpha = any(c.isalpha() for c in raw_secret)
            has_digit = any(c.isdigit() for c in raw_secret)
            if has_alpha and has_digit and _shannon_entropy(raw_secret) >= 3.8:
                snippet = _clip_excerpt(body, match.start(), match.end(), [raw_secret])
                _emit(
                    "high_entropy_secret",
                    "medium",
                    raw_secret,
                    location="response_body",
                    snippet=snippet,
                    field_name=field_name,
                )

    for header_name, header_val in ctx["resp_headers"]:
        lowered = header_name.lower()
        if lowered in _SKIP_SECRET_HEADERS or not header_val:
            continue
        for secret_type, severity, pattern, group_idx in _DIRECT_SECRET_PATTERNS:
            for match in pattern.finditer(header_val):
                raw_secret = match.group(group_idx)
                _emit(
                    secret_type,
                    severity,
                    raw_secret,
                    location=f"response_header:{header_name}",
                    snippet=f"{header_name}: {REDACTED}",
                    field_name=header_name,
                )

    return signals


def _scan_stack_traces(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    body = ctx["resp_text"]
    if not body:
        return []
    signals: list[dict[str, Any]] = []
    matched_frameworks: set[str] = set()
    for framework, pattern in _STACK_TRACE_PATTERNS:
        if framework == "java" and "spring" in matched_frameworks:
            continue
        match = pattern.search(body)
        if not match:
            continue
        matched_frameworks.add(framework)
        excerpt = _clip_excerpt(body, match.start(), min(match.end(), match.start() + 200))
        fp = _fingerprint("stack_trace", ctx["host"], ctx["url_template"], framework)
        signals.append(
            _make_signal(
                traffic_id=ctx["traffic_id"],
                signal_kind="stack_trace",
                severity="medium",
                fingerprint=fp,
                summary=(
                    f"响应暴露 {framework} 框架堆栈跟踪 "
                    f"(HTTP {ctx['status']}) @ {ctx['clean_url']}"
                ),
                details={
                    "framework": framework,
                    "status": ctx["status"],
                    "url": ctx["clean_url"],
                    "excerpt": excerpt,
                },
            )
        )
    return signals


def _scan_graphql_introspection(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    body = ctx["resp_text"].strip()
    if not body or ("__schema" not in body and "__type" not in body):
        return []
    has_schema = False
    has_type = False
    type_count: int | None = None
    parsed = ctx["resp_json"]
    if isinstance(parsed, dict):
        data = parsed.get("data")
        if isinstance(data, dict):
            schema_obj = data.get("__schema")
            if isinstance(schema_obj, dict) and any(
                k in schema_obj for k in ("types", "queryType", "mutationType", "directives")
            ):
                has_schema = True
                if isinstance(schema_obj.get("types"), list):
                    type_count = len(schema_obj["types"])
            type_obj = data.get("__type")
            if isinstance(type_obj, dict) and (
                "name" in type_obj
                and any(k in type_obj for k in ("fields", "kind", "inputFields", "enumValues"))
            ):
                has_type = True
    else:
        has_schema = bool(_GQL_SCHEMA_RE.search(body))
        has_type = bool(_GQL_TYPE_RE.search(body))

    if not (has_schema or has_type):
        return []
    fp = _fingerprint("graphql_introspection", ctx["host"], ctx["url_template"])
    return [
        _make_signal(
            traffic_id=ctx["traffic_id"],
            signal_kind="graphql_introspection",
            severity="medium",
            fingerprint=fp,
            summary=f"GraphQL Introspection 响应开启 @ {ctx['clean_url']}",
            details={
                "url": ctx["clean_url"],
                "has_schema": has_schema,
                "has_type": has_type,
                "type_count": type_count,
            },
        )
    ]


def _origin_host(origin: str) -> str:
    if not origin:
        return ""
    if origin.lower() == "null":
        return "null"
    parsed = urlsplit(origin)
    return (parsed.hostname or "").lower()


def _scan_permissive_cors(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    resp_headers = ctx["resp_headers"]
    acao = _header_first(resp_headers, "access-control-allow-origin")
    if not acao:
        return []
    acac_raw = _header_first(resp_headers, "access-control-allow-credentials") or ""
    acac = acac_raw.strip().lower() == "true"
    req_origin = _header_first(ctx["req_headers"], "origin")
    target_host = ctx["host"].lower()

    reason: str | None = None
    severity = "medium"

    if acao == "*" and acac:
        reason = "wildcard_with_credentials"
        severity = "high"
    elif acao.lower() == "null" and acac:
        reason = "null_origin_with_credentials"
        severity = "high"
    elif req_origin and acao == req_origin:
        origin_host = _origin_host(req_origin)
        if origin_host and origin_host != target_host:
            if acac:
                reason = "reflected_origin_with_credentials"
                severity = "high"
            else:
                reason = "reflected_arbitrary_origin"
                severity = "medium"

    if not reason:
        return []
    fp = _fingerprint("permissive_cors", ctx["host"], ctx["url_template"], reason)
    return [
        _make_signal(
            traffic_id=ctx["traffic_id"],
            signal_kind="permissive_cors",
            severity=severity,
            fingerprint=fp,
            summary=(
                f"宽松 CORS 配置 ({reason}): ACAO={acao}, "
                f"ACAC={str(acac).lower()} @ {ctx['clean_url']}"
            ),
            details={
                "url": ctx["clean_url"],
                "reason": reason,
                "acao": acao[:256],
                "acac": acac,
                "request_origin": (req_origin or "")[:256] or None,
            },
        )
    ]


def _extract_request_params(ctx: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return list of (location, param_name, raw_value) excluding sensitive params."""
    out: list[tuple[str, str, str]] = []
    parsed_url = urlsplit(ctx["url"])
    for key, val in parse_qsl(parsed_url.query, keep_blank_values=False):
        if key and val and not _SENSITIVE_PARAM_RE.search(key):
            out.append(("query", key, val))

    req_text = ctx["req_text"]
    if not req_text:
        return out
    req_ct = (_header_first(ctx["req_headers"], "content-type") or "").lower()
    if "application/x-www-form-urlencoded" in req_ct:
        for key, val in parse_qsl(req_text, keep_blank_values=False):
            if key and val and not _SENSITIVE_PARAM_RE.search(key):
                out.append(("body", key, val))
    elif "json" in req_ct or req_text.lstrip().startswith("{"):
        try:
            data = json.loads(req_text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            _walk_json_strings(data, "", out, depth=0)
    return out[:64]


def _walk_json_strings(
    node: Any, prefix: str, out: list[tuple[str, str, str]], *, depth: int
) -> None:
    if depth > 6 or len(out) >= 64:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if _SENSITIVE_PARAM_RE.search(path):
                continue
            _walk_json_strings(value, path, out, depth=depth + 1)
    elif isinstance(node, list):
        for item in node[:3]:
            _walk_json_strings(item, f"{prefix}[]", out, depth=depth + 1)
    elif isinstance(node, str) and node:
        out.append(("body", prefix or "body", node))


def _scan_reflection(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    resp_text = ctx["resp_text"]
    if not resp_text:
        return []
    resp_ct = (ctx["resp_content_type"] or "").split(";", 1)[0].strip().lower()
    is_html = resp_ct in {"text/html", "application/xhtml+xml"}
    is_json = resp_ct == "application/json" or resp_ct.endswith("+json")
    if not (is_html or is_json):
        return []
    content_kind = "html" if is_html else "json"

    signals: list[dict[str, Any]] = []
    seen_params: set[tuple[str, str]] = set()
    for location, param_name, raw_val in _extract_request_params(ctx):
        if (location, param_name) in seen_params:
            continue
        if _is_placeholder_secret(raw_val) or _JWT_RE.match(raw_val):
            continue
        has_special = any(ch in _HTML_SPECIAL_CHARS for ch in raw_val)
        if has_special:
            if len(raw_val) < 3:
                continue
        else:
            if len(raw_val) < 6 or raw_val.isdigit() or raw_val.lower() in _REFLECTION_STOPWORDS:
                continue
        if raw_val not in resp_text:
            continue
        seen_params.add((location, param_name))
        if is_html and has_special:
            severity = "high"
        elif is_html or has_special:
            severity = "medium"
        else:
            severity = "low"
        safe_preview = redact_sensitive_text(raw_val)[:64]
        fp = _fingerprint(
            "reflection",
            ctx["host"],
            ctx["url_template"],
            location,
            param_name,
            content_kind,
        )
        signals.append(
            _make_signal(
                traffic_id=ctx["traffic_id"],
                signal_kind="reflection",
                severity=severity,
                fingerprint=fp,
                summary=(
                    f"请求参数 {location}:{param_name} 未编码反射至 "
                    f"{content_kind.upper()} 响应 @ {ctx['clean_url']}"
                ),
                details={
                    "url": ctx["clean_url"],
                    "param_location": location,
                    "param_name": param_name[:128],
                    "content_kind": content_kind,
                    "unencoded_special_chars": has_special,
                    "value_preview": safe_preview,
                },
            )
        )
    return signals


def _scan_version_fingerprints(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for header_name in _VERSION_HEADERS:
        val = _header_first(ctx["resp_headers"], header_name)
        if not val:
            continue
        cleaned = " ".join(val.split())[:160]
        key = (header_name, cleaned.lower())
        if key in seen:
            continue
        seen.add(key)
        has_version = bool(_VERSION_NUMBER_RE.search(cleaned))
        severity = "low" if has_version else "info"
        fp = _fingerprint("version_fingerprint", ctx["host"], header_name, cleaned.lower())
        signals.append(
            _make_signal(
                traffic_id=ctx["traffic_id"],
                signal_kind="version_fingerprint",
                severity=severity,
                fingerprint=fp,
                summary=f"响应头 {header_name} 暴露指纹: {cleaned} @ {ctx['host']}",
                details={
                    "source": f"header:{header_name}",
                    "banner": cleaned,
                    "has_version": has_version,
                    "host": ctx["host"],
                    "url": ctx["clean_url"],
                },
            )
        )

    body = ctx["resp_text"]
    if body:
        for match in _BODY_VERSION_RE.finditer(body):
            banner = " ".join(match.group(1).split())[:120]
            key = ("body", banner.lower())
            if key in seen:
                continue
            seen.add(key)
            fp = _fingerprint("version_fingerprint", ctx["host"], "body", banner.lower())
            signals.append(
                _make_signal(
                    traffic_id=ctx["traffic_id"],
                    signal_kind="version_fingerprint",
                    severity="low",
                    fingerprint=fp,
                    summary=f"响应体暴露组件版本指纹: {banner} @ {ctx['host']}",
                    details={
                        "source": "body_banner",
                        "banner": banner,
                        "has_version": True,
                        "host": ctx["host"],
                        "url": ctx["clean_url"],
                    },
                )
            )
            if len(signals) >= 8:
                break

    return signals


def _scan_sensitive_comments(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    body = ctx["resp_text"]
    if not body:
        return []
    resp_ct = (ctx["resp_content_type"] or "").split(";", 1)[0].strip().lower()
    url_path = urlsplit(ctx["url"]).path.lower()
    is_html = resp_ct in {"text/html", "application/xhtml+xml"} or "<!--" in body
    is_js = (
        "javascript" in resp_ct
        or "ecmascript" in resp_ct
        or url_path.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts"))
    )
    if not (is_html or is_js):
        return []

    comments: list[tuple[str, str]] = []
    if is_html:
        for match in _HTML_COMMENT_RE.finditer(body):
            comments.append(("html", match.group(1)))
    if is_js:
        for match in _JS_BLOCK_COMMENT_RE.finditer(body):
            comments.append(("js_block", match.group(1)))
        for match in _JS_LINE_COMMENT_RE.finditer(body):
            comments.append(("js_line", match.group(1)))

    signals: list[dict[str, Any]] = []
    for comment_kind, raw_comment in comments:
        text = raw_comment.strip()
        if len(text) < 4:
            continue
        high_match = _SENSITIVE_COMMENT_HIGH_RE.search(text)
        low_match = None if high_match else _SENSITIVE_COMMENT_LOW_RE.search(text)
        if not (high_match or low_match):
            continue
        matched_keyword = (high_match or low_match).group(0).lower()
        severity = "medium" if high_match else "low"
        safe_excerpt = redact_sensitive_text(text)
        safe_excerpt = " ".join(safe_excerpt.split())
        if len(safe_excerpt) > MAX_SNIPPET_CHARS:
            safe_excerpt = safe_excerpt[: MAX_SNIPPET_CHARS - 1] + "…"
        comment_hash = hashlib.sha256(safe_excerpt.encode("utf-8")).hexdigest()[:16]
        fp = _fingerprint(
            "sensitive_comment", ctx["host"], ctx["url_template"], comment_hash
        )
        signals.append(
            _make_signal(
                traffic_id=ctx["traffic_id"],
                signal_kind="sensitive_comment",
                severity=severity,
                fingerprint=fp,
                summary=(
                    f"响应 {comment_kind} 注释含敏感关键词 ({matched_keyword}) "
                    f"@ {ctx['clean_url']}"
                ),
                details={
                    "comment_kind": comment_kind,
                    "keyword": matched_keyword,
                    "url": ctx["clean_url"],
                    "excerpt": safe_excerpt,
                },
            )
        )
        if len(signals) >= 6:
            break
    return signals


def scan_exchange(exchange: Any) -> list[dict[str, Any]]:
    """Deterministically scan one HTTP exchange for passive security signals.

    Accepts a mapping or object exposing ``id`` (or ``traffic_id``), ``url``,
    ``host``, ``method``, ``status``, ``req_head``, ``req_body``, ``resp_head``,
    ``resp_body``, ``content_type`` / ``resp_type``, and optional ``url_template``.
    """
    traffic_id = str(_field(exchange, "id") or _field(exchange, "traffic_id") or "")
    url = str(_field(exchange, "url") or "")
    parsed_url = urlsplit(url)
    host = str(_field(exchange, "host") or parsed_url.hostname or "").lower()
    url_template = str(_field(exchange, "url_template") or parsed_url.path or "/")
    status = int(_field(exchange, "status") or 0)
    req_head = str(_field(exchange, "req_head") or "")
    resp_head = str(_field(exchange, "resp_head") or "")
    req_headers = _parse_headers(req_head)
    resp_headers = _parse_headers(resp_head)
    resp_ct = str(
        _field(exchange, "content_type")
        or _field(exchange, "resp_type")
        or _header_first(resp_headers, "content-type")
        or ""
    )
    req_ct = str(
        _field(exchange, "req_type")
        or _header_first(req_headers, "content-type")
        or ""
    )
    req_text = _decode_body(_field(exchange, "req_body"), req_ct)
    resp_text = _decode_body(_field(exchange, "resp_body"), resp_ct)

    resp_json: Any = None
    stripped_resp = resp_text.lstrip()
    if stripped_resp.startswith(("{", "[")):
        try:
            resp_json = json.loads(resp_text)
        except ValueError:
            resp_json = None

    ctx = {
        "traffic_id": traffic_id,
        "url": url,
        "clean_url": _clean_url(url),
        "host": host,
        "url_template": url_template,
        "status": status,
        "req_headers": req_headers,
        "resp_headers": resp_headers,
        "resp_content_type": resp_ct,
        "req_text": req_text,
        "resp_text": resp_text,
        "resp_json": resp_json,
    }

    raw_signals: list[dict[str, Any]] = []
    raw_signals.extend(_scan_hardcoded_secrets(ctx))
    raw_signals.extend(_scan_stack_traces(ctx))
    raw_signals.extend(_scan_graphql_introspection(ctx))
    raw_signals.extend(_scan_permissive_cors(ctx))
    raw_signals.extend(_scan_reflection(ctx))
    raw_signals.extend(_scan_version_fingerprints(ctx))
    raw_signals.extend(_scan_sensitive_comments(ctx))

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_signals:
        key = (item["signal_kind"], item["fingerprint"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
        if len(deduped) >= MAX_SIGNALS_PER_EXCHANGE:
            break
    return deduped


def record_signals(
    conn,
    project_id: str,
    signals: Sequence[Mapping[str, Any] | Any],
    *,
    asset_id: str | None = None,
) -> list[dict[str, Any]]:
    """Persist deduplicated passive signals into ``investigation_passive_signals``.

    Deduplicates by ``(project_id, signal_kind, fingerprint)`` both within the
    incoming batch and against existing rows, using MySQL ``ON DUPLICATE KEY``
    for concurrency safety. Returns newly persisted signal records.
    """
    if not signals:
        return []

    normalized: list[dict[str, Any]] = []
    batch_keys: set[tuple[str, str]] = set()
    for item in signals:
        kind = str(_field(item, "signal_kind") or "")[:48]
        fp = str(_field(item, "fingerprint") or "")
        if not kind or len(fp) != 64:
            continue
        key = (kind, fp)
        if key in batch_keys:
            continue
        batch_keys.add(key)
        details = _field(item, "details")
        if details is None:
            details = _field(item, "details_json") or {}
        normalized.append(
            {
                "traffic_id": str(_field(item, "traffic_id") or "unknown")[:32],
                "signal_kind": kind,
                "severity": str(_field(item, "severity") or "info")[:16],
                "fingerprint": fp,
                "summary": str(_field(item, "summary") or "")[:4000],
                "details": dict(details) if isinstance(details, Mapping) else {},
                "asset_id": _field(item, "asset_id") or asset_id,
            }
        )

    if not normalized:
        return []

    fingerprints = sorted({item["fingerprint"] for item in normalized})
    existing_keys = {
        (row[0], row[1])
        for row in conn.execute(
            select(SIGNALS.c.signal_kind, SIGNALS.c.fingerprint).where(
                SIGNALS.c.project_id == project_id,
                SIGNALS.c.fingerprint.in_(fingerprints),
            )
        ).all()
    }

    now = utc_now()
    inserted: list[dict[str, Any]] = []
    for item in normalized:
        key = (item["signal_kind"], item["fingerprint"])
        if key in existing_keys:
            continue
        signal_id = f"ps_{uuid4().hex}"
        row_values = {
            "id": signal_id,
            "project_id": project_id,
            "asset_id": item["asset_id"],
            "traffic_id": item["traffic_id"],
            "signal_kind": item["signal_kind"],
            "severity": item["severity"],
            "fingerprint": item["fingerprint"],
            "summary": item["summary"],
            "details_json": item["details"],
            "created_at": now,
        }
        result = conn.execute(
            insert(SIGNALS)
            .values(**row_values)
            .on_duplicate_key_update(pk_id=SIGNALS.c.pk_id)
        )
        # On MySQL, rowcount == 1 for insert, 0 for no-op duplicate; on SQLite ON CONFLICT DO NOTHING, rowcount == 1 or 0.
        if result.rowcount != 0:
            existing_keys.add(key)
            inserted.append(
                {
                    "id": signal_id,
                    "project_id": project_id,
                    "asset_id": item["asset_id"],
                    "traffic_id": item["traffic_id"],
                    "signal_kind": item["signal_kind"],
                    "severity": item["severity"],
                    "fingerprint": item["fingerprint"],
                    "summary": item["summary"],
                    "details": item["details"],
                    "created_at": now.isoformat(),
                }
            )
    return inserted


def list_signals(
    conn,
    project_id: str,
    *,
    asset_id: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """List persisted passive signals for Decide & endpoint detail views."""
    capped_limit = max(1, min(int(limit), 200))
    severity_order = case(
        SEVERITY_RANK,
        value=SIGNALS.c.severity,
        else_=9,
    )
    stmt = select(SIGNALS).where(SIGNALS.c.project_id == project_id)
    if asset_id is not None:
        stmt = stmt.where(SIGNALS.c.asset_id == asset_id)
    stmt = stmt.order_by(severity_order.asc(), SIGNALS.c.pk_id.desc()).limit(
        capped_limit
    )
    rows = conn.execute(stmt).mappings().all()
    return [
        {
            "id": row["id"],
            "project_id": row["project_id"],
            "asset_id": row["asset_id"],
            "traffic_id": row["traffic_id"],
            "signal_kind": row["signal_kind"],
            "severity": row["severity"],
            "fingerprint": row["fingerprint"],
            "summary": row["summary"],
            "details": row["details_json"] or {},
            "created_at": (
                row["created_at"].isoformat()
                if hasattr(row["created_at"], "isoformat")
                else row["created_at"]
            ),
        }
        for row in rows
    ]
