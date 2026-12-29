"""Traffic Static Artifact Harvester & Zero-Token Deterministic Unpacker (P2-C1).

Reads recorded egress-gateway traffic (read-only) for ``in_scope`` hosts only,
identifies static web artifacts (JS bundles, SourceMaps, OpenAPI/Swagger specs,
GraphQL schemas, WASM modules), deduplicates by SHA-256 into read-only storage,
runs zero-token deterministic static analysis to extract API endpoints,
signing/crypto anchors, dangerous DOM sinks, and redacted secrets, and upserts
structured ``static_material`` observations into the investigation asset graph.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import yaml
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select, update
from sqlalchemy.dialects.mysql import insert as mysql_insert

from cyber_agent.core.errors import InvalidInput
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import capability_flags, traffic
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import intercept
from cyber_agent.scenarios.investigation.assets import scope as asset_scope
from cyber_agent.scenarios.investigation.assets import service as asset_service
from cyber_agent.scenarios.investigation.assets.identity import host_name, normalize
from cyber_agent.scenarios.investigation.assets.models import (
    MaterialRef,
    ObservationInput,
    ParameterInput,
)

LOG = logging.getLogger(__name__)

ARTIFACT_KINDS = ("js", "sourcemap", "openapi", "graphql", "wasm")
HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_EXCERPT_CHARS = 160
MAX_ENDPOINTS_PER_ARTIFACT = 200
MAX_FINDINGS_PER_CATEGORY = 100
MAX_WASM_STRINGS = 5000
MAX_WASM_EXPORTS = 1000
SYSTEM_RUN_ID = "system:static_harvester"

_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PARAM_NAME_RE = re.compile(r"^[\w.\[\]-]{1,100}$")

# Inline or external sourceMappingURL directive in JS bundles.
_SOURCEMAP_URL_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")
_DATA_URI_B64_RE = re.compile(
    r"^data:application/json(?:;[^;,]+)*;base64,([A-Za-z0-9+/=\s]+)$",
    re.IGNORECASE,
)

# JS endpoint extraction patterns.
_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(?P<q>['"`])(?P<url>[^'"`\r\n]{1,512})(?P=q)"""
    r"""(?:\s*,\s*\{(?P<opts>[^}]{0,400})\})?""",
)
_FETCH_METHOD_RE = re.compile(
    r"""\bmethod\s*:\s*['"`](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['"`]""",
    re.IGNORECASE,
)
_AXIOS_METHOD_RE = re.compile(
    r"""\b(?:axios|http|api|client|request)\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*(?P<q>['"`])(?P<url>[^'"`\r\n]{1,512})(?P=q)""",
    re.IGNORECASE,
)
_AXIOS_OBJ_RE = re.compile(
    r"""\baxios\s*\(\s*\{(?P<body>[^}]{0,400})\}""",
)
_OBJ_URL_RE = re.compile(
    r"""\burl\s*:\s*(?P<q>['"`])(?P<url>[^'"`\r\n]{1,512})(?P=q)""",
)
_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*['"`](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['"`]\s*,\s*(?P<q>['"`])(?P<url>[^'"`\r\n]{1,512})(?P=q)""",
    re.IGNORECASE,
)
_ROUTER_METHOD_RE = re.compile(
    r"""\b(?:router|app|server)\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*(?P<q>['"`])(?P<url>/[^'"`\r\n]{1,512})(?P=q)""",
    re.IGNORECASE,
)
_ROUTER_PATH_PROP_RE = re.compile(
    r"""\b(?:path|route|endpoint)\s*:\s*(?P<q>['"`])(?P<url>/[A-Za-z0-9_./:{}$-]{1,512})(?P=q)""",
)
_GENERIC_API_PATH_RE = re.compile(
    r"""(?P<q>['"`])(?P<url>/(?:api|v[0-9]+|graphql|admin|auth|oauth|internal|rpc|rest|backend|gateway)(?:/[^'"`\s\\<>]{0,256})?)(?P=q)""",
)

_TEMPLATE_EXPR_RE = re.compile(r"\$\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}")
_COLON_PARAM_RE = re.compile(r"(?<=/)[:]([A-Za-z_][A-Za-z0-9_.-]*)")
_BRACE_PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.-]*)\}")

# Signing / crypto anchors.
_SIGNING_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("createHmac", "signing", re.compile(r"\bcreateHmac\b")),
    ("createSign", "signing", re.compile(r"\bcreateSign\b")),
    ("CryptoJS", "crypto", re.compile(r"\bCryptoJS(?:\.[A-Za-z0-9_]+)?\b")),
    ("signRequest", "signing", re.compile(r"\bsignRequest\b")),
    (
        "signatureHelper",
        "signing",
        re.compile(r"\b(?:generateSignature|computeSignature|buildSignature|verifySignature)\b"),
    ),
    (
        "X-Signature",
        "signing",
        re.compile(r"\bX-(?:Request-)?Sign(?:ature)?\b", re.IGNORECASE),
    ),
    ("hmac", "signing", re.compile(r"\bhmac(?:sha\d+|md5)?\b", re.IGNORECASE)),
    ("encrypt", "crypto", re.compile(r"\b(?:subtle\.)?encrypt\s*\(")),
    ("decrypt", "crypto", re.compile(r"\b(?:subtle\.)?decrypt\s*\(")),
    (
        "createCipher",
        "crypto",
        re.compile(r"\bcreate(?:De)?[Cc]ipher(?:iv)?\b"),
    ),
)

# Dangerous DOM / JS execution sinks.
_DOM_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("innerHTML", re.compile(r"\.innerHTML\b")),
    ("outerHTML", re.compile(r"\.outerHTML\b")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("eval", re.compile(r"(?<![A-Za-z0-9_$.])\beval\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\s*\(")),
    ("postMessage", re.compile(r"\bpostMessage\s*\(")),
)

# Known secret patterns (ALWAYS redacted before persistence or return).
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    (
        "jwt",
        re.compile(
            r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        ),
    ),
    (
        "private_key",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"),
    ),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b")),
    ("stripe_key", re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{16,})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{12,})\b")),
    (
        "bearer_token",
        re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b"),
    ),
    (
        "assigned_secret",
        re.compile(
            r"""\b(?:secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|signing[_-]?key|client[_-]?secret|hmac[_-]?secret|jwt[_-]?secret|session[_-]?secret|password|passwd)\b\s*[:=]\s*['"`]([^'"`\s]{12,256})['"`]""",
            re.IGNORECASE,
        ),
    ),
    (
        "crypto_secret_arg",
        re.compile(
            r"""\b(?:createHmac|HmacSHA\d+|HmacMD5|createCipheriv|createDecipheriv|encrypt|decrypt)\s*\([^,\r\n]{1,64},\s*['"`]([^'"`\s]{12,256})['"`]""",
            re.IGNORECASE,
        ),
    ),
)

_HIGH_ENTROPY_LITERAL_RE = re.compile(r"""['"`]([A-Za-z0-9+/=_!@#$%^&*.-]{24,128})['"`]""")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SAFE_TOKEN_IGNORE_PREFIXES = (
    "http://",
    "https://",
    "data:",
    "/",
    "application/",
    "text/",
    "Mozilla/",
)

# GraphQL SDL lightweight patterns.
_GQL_SDL_BLOCK_RE = re.compile(
    r"\btype\s+(Query|Mutation|Subscription)\s*\{([^}]{0,16384})\}",
    re.MULTILINE,
)
_GQL_SDL_FIELD_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([^\r\n#]+)",
    re.MULTILINE,
)
_GQL_SDL_ARG_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_\[\]!]+)")

# WASM printable strings and URLs.
_PRINTABLE_ASCII_RE = re.compile(rb"[ -~]{4,256}")
_WASM_URL_OR_PATH_RE = re.compile(
    r"""(?:https?://[A-Za-z0-9._:-]+(?:/[^\s'"`<>]*)?|/(?:api|v[0-9]+|graphql|admin|auth|internal|rpc)(?:/[A-Za-z0-9_./:{}-]*)?)"""
)


def default_artifact_root() -> Path:
    base = Path(os.getenv("CYBER_AGENT_DATA_DIR", "data"))
    return base / "static-artifacts"


def _validate_project_id(project_id: str) -> str:
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
        raise InvalidInput(f"invalid project_id for static harvester: {project_id!r}")
    return project_id


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_secret(candidate: str) -> bool:
    if len(candidate) < 24 or len(candidate) > 128:
        return False
    if candidate.startswith(_SAFE_TOKEN_IGNORE_PREFIXES):
        return False
    if _UUID_RE.fullmatch(candidate):
        return False
    if "/" in candidate and candidate.count("/") >= 2:
        return False
    has_upper = any(c.isupper() for c in candidate)
    has_lower = any(c.islower() for c in candidate)
    has_digit = any(c.isdigit() for c in candidate)
    if (int(has_upper) + int(has_lower) + int(has_digit)) < 3:
        return False
    return _shannon_entropy(candidate) >= 4.2


def _redact_secret_value(kind: str, raw: str) -> str:
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"<redacted:{kind}:len={len(raw)}:sha256={digest}>"


def _scrub_excerpt(text: str, raw_secrets: set[str] | None = None) -> str:
    """Scrub any known or detected secret values from an excerpt string."""
    cleaned = text.strip()
    if raw_secrets:
        for secret in sorted(raw_secrets, key=len, reverse=True):
            if secret and secret in cleaned:
                cleaned = cleaned.replace(secret, "<redacted>")
    for _, pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub(
            lambda m: m.group(0).replace(m.group(1), "<redacted>"), cleaned
        )
    cleaned = re.sub(
        r"(?i)\b(authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*[:=]\s*[^\s,;\"']+",
        r"\1: <redacted>",
        cleaned,
    )
    if len(cleaned) > MAX_EXCERPT_CHARS:
        cleaned = cleaned[: MAX_EXCERPT_CHARS - 1] + "…"
    return cleaned


def _normalize_extracted_path(raw_url: str) -> tuple[str | None, str, list[dict[str, str]]]:
    """Normalize an extracted URL or path and extract path/query parameters.

    Returns ``(normalized_target_or_path, route_kind, parameters)``.
    """
    value = raw_url.strip()
    if not value or value.startswith(("javascript:", "mailto:", "data:", "blob:", "#")):
        return None, "exact", []
    # Strip fragment and separate query string.
    value = value.split("#", 1)[0]
    base, has_q, query_str = value.partition("?")
    params: list[dict[str, str]] = []
    seen_params: set[tuple[str, str]] = set()
    if has_q and query_str:
        for qname, _ in parse_qsl(query_str, keep_blank_values=True):
            qclean = qname.strip()
            if _PARAM_NAME_RE.fullmatch(qclean) and (qclean, "query") not in seen_params:
                seen_params.add((qclean, "query"))
                params.append({"name": qclean, "location": "query"})

    # Convert JS template interpolation `${id}` and Express `:id` to `{id}`.
    normalized = _TEMPLATE_EXPR_RE.sub(r"{\1}", base)
    normalized = _COLON_PARAM_RE.sub(r"{\1}", normalized)

    if any(ord(c) < 32 or c.isspace() or c == "\\" for c in normalized):
        return None, "exact", []

    for match in _BRACE_PARAM_RE.finditer(normalized):
        pname = match.group(1)
        if _PARAM_NAME_RE.fullmatch(pname) and (pname, "path") not in seen_params:
            seen_params.add((pname, "path"))
            params.append({"name": pname, "location": "path"})

    route_kind = "declared_template" if "{" in normalized else "exact"

    if normalized.startswith(("http://", "https://")):
        parsed = urlsplit(normalized)
        if not parsed.hostname or parsed.username or parsed.password:
            return None, "exact", []
        return normalized, route_kind, params
    if not normalized.startswith("/"):
        return None, "exact", []
    # Reject obvious static asset paths when picked up by generic matchers.
    lowered = normalized.lower()
    if lowered.endswith(
        (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".eot")
    ):
        return None, "exact", []
    return normalized, route_kind, params


def _extension_for(kind: str, content_bytes: bytes, url_path: str) -> str:
    lower_path = url_path.lower()
    if kind == "js":
        if lower_path.endswith(".mjs"):
            return ".mjs"
        return ".js"
    if kind == "sourcemap":
        return ".js.map"
    if kind == "openapi":
        stripped = content_bytes.lstrip()
        if stripped.startswith(b"{"):
            return ".json"
        return ".yaml"
    if kind == "graphql":
        stripped = content_bytes.lstrip()
        if stripped.startswith(b"{"):
            return ".graphql.json"
        return ".graphql"
    if kind == "wasm":
        return ".wasm"
    return ".bin"


def _try_parse_json(content_bytes: bytes) -> Any:
    stripped = content_bytes.lstrip()
    if not stripped or not stripped.startswith((b"{", b"[")):
        return None
    try:
        return json.loads(content_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None


def _try_parse_yaml_openapi(content_bytes: bytes) -> dict[str, Any] | None:
    try:
        text = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not re.search(r"(?m)^\s*(?:openapi|swagger)\s*:", text):
        return None
    try:
        loaded = yaml.safe_load(text)
    except Exception:
        return None
    if isinstance(loaded, dict) and ("openapi" in loaded or "swagger" in loaded):
        return loaded
    return None


def classify_artifact(url: str, content_type: str, content_bytes: bytes) -> str | None:
    """Classify a recorded HTTP response as a static artifact kind or None."""
    if not content_bytes or len(content_bytes) > MAX_ARTIFACT_BYTES:
        return None
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    path = urlsplit(url or "").path.lower()

    # 1. WASM (magic bytes, extension, or content-type).
    if (
        content_bytes.startswith(b"\x00asm")
        or path.endswith(".wasm")
        or ct == "application/wasm"
    ):
        return "wasm"

    # 2. Try JSON-based structured formats (SourceMap, OpenAPI, GraphQL introspection).
    parsed_json = _try_parse_json(content_bytes)
    if isinstance(parsed_json, dict):
        if (
            (path.endswith(".map") or ct == "application/sourcemap")
            and ("sources" in parsed_json or "mappings" in parsed_json)
        ) or (
            parsed_json.get("version") == 3
            and isinstance(parsed_json.get("sources"), list)
            and ("mappings" in parsed_json or "sourcesContent" in parsed_json)
        ):
            return "sourcemap"
        if ("openapi" in parsed_json or "swagger" in parsed_json) and isinstance(
            parsed_json.get("paths"), dict
        ):
            return "openapi"
        if "__schema" in parsed_json or (
            isinstance(parsed_json.get("data"), dict)
            and "__schema" in parsed_json["data"]
        ):
            return "graphql"

    # 3. SourceMap by extension even if truncated/non-standard JSON.
    if path.endswith((".js.map", ".mjs.map", ".cjs.map", ".map")) or ct == "application/sourcemap":
        if parsed_json is not None:
            return "sourcemap"
        return None

    # 4. OpenAPI / Swagger YAML.
    if (
        path.endswith((".yaml", ".yml"))
        or "yaml" in ct
        or "openapi" in path
        or "swagger" in path
    ):
        if _try_parse_yaml_openapi(content_bytes) is not None:
            return "openapi"

    # 5. GraphQL SDL.
    if path.endswith((".graphql", ".gql")) or ct == "application/graphql":
        return "graphql"

    # 6. JS bundles.
    if (
        path.endswith((".js", ".mjs", ".cjs"))
        or "javascript" in ct
        or "ecmascript" in ct
    ):
        return "js"

    return None


def _analyze_js_text(
    text: str,
    *,
    artifact_ref: str,
    source_file: str | None = None,
) -> dict[str, Any]:
    """Zero-token deterministic line-by-line analyzer for JavaScript source text."""
    endpoints: list[dict[str, Any]] = []
    seen_endpoints: set[tuple[str, str]] = set()
    signing_anchors: list[dict[str, Any]] = []
    seen_signing: set[tuple[str, int]] = set()
    dom_sinks: list[dict[str, Any]] = []
    seen_sinks: set[tuple[str, int]] = set()
    secrets: list[dict[str, Any]] = []
    seen_secret_hashes: set[tuple[str, int]] = set()

    def _add_endpoint(method: str, raw_url: str, line_no: int) -> None:
        if len(endpoints) >= MAX_ENDPOINTS_PER_ARTIFACT:
            return
        norm_url, route_kind, params = _normalize_extracted_path(raw_url)
        if not norm_url:
            return
        m_upper = method.upper()
        if m_upper not in HTTP_METHODS:
            m_upper = "GET"
        key = (m_upper, norm_url)
        if key in seen_endpoints:
            return
        seen_endpoints.add(key)
        entry: dict[str, Any] = {
            "method": m_upper,
            "path": norm_url,
            "route_kind": route_kind,
            "parameters": params,
            "line": line_no,
            "code_anchor": f"{artifact_ref}:L{line_no}",
            "summary": f"Static JS route {m_upper} {norm_url}",
            "needs_followup": False,
        }
        if source_file:
            entry["source_file"] = source_file
        endpoints.append(entry)

    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        if not line or not line.strip():
            continue
        # Detect secrets on this line first so excerpts can be cleanly scrubbed.
        line_raw_secrets: set[str] = set()
        if len(secrets) < MAX_FINDINGS_PER_CATEGORY:
            for secret_kind, pat in _SECRET_PATTERNS:
                for m in pat.finditer(line):
                    raw_val = m.group(1)
                    if not raw_val or raw_val == "<redacted>":
                        continue
                    line_raw_secrets.add(raw_val)
                    digest = hashlib.sha256(raw_val.encode("utf-8", errors="replace")).hexdigest()
                    dedup_key = (digest, line_no)
                    if dedup_key in seen_secret_hashes:
                        continue
                    seen_secret_hashes.add(dedup_key)
                    sec_entry: dict[str, Any] = {
                        "kind": secret_kind,
                        "redacted_value": _redact_secret_value(secret_kind, raw_val),
                        "line": line_no,
                        "code_anchor": f"{artifact_ref}:L{line_no}",
                        "needs_followup": True,
                    }
                    if source_file:
                        sec_entry["source_file"] = source_file
                    secrets.append(sec_entry)
            for m in _HIGH_ENTROPY_LITERAL_RE.finditer(line):
                cand = m.group(1)
                if cand in line_raw_secrets:
                    continue
                if _is_high_entropy_secret(cand):
                    line_raw_secrets.add(cand)
                    digest = hashlib.sha256(cand.encode("utf-8", errors="replace")).hexdigest()
                    dedup_key = (digest, line_no)
                    if dedup_key in seen_secret_hashes:
                        continue
                    seen_secret_hashes.add(dedup_key)
                    sec_entry = {
                        "kind": "high_entropy_secret",
                        "redacted_value": _redact_secret_value("high_entropy_secret", cand),
                        "line": line_no,
                        "code_anchor": f"{artifact_ref}:L{line_no}",
                        "needs_followup": True,
                    }
                    if source_file:
                        sec_entry["source_file"] = source_file
                    secrets.append(sec_entry)

        # 1. API endpoints.
        for m in _FETCH_RE.finditer(line):
            opts = m.group("opts") or ""
            mm = _FETCH_METHOD_RE.search(opts)
            _add_endpoint(mm.group(1) if mm else "GET", m.group("url"), line_no)
        for m in _AXIOS_METHOD_RE.finditer(line):
            _add_endpoint(m.group(1), m.group("url"), line_no)
        for m in _AXIOS_OBJ_RE.finditer(line):
            body = m.group("body")
            um = _OBJ_URL_RE.search(body)
            if um:
                mm = _FETCH_METHOD_RE.search(body)
                _add_endpoint(mm.group(1) if mm else "GET", um.group("url"), line_no)
        for m in _XHR_OPEN_RE.finditer(line):
            _add_endpoint(m.group(1), m.group("url"), line_no)
        for m in _ROUTER_METHOD_RE.finditer(line):
            _add_endpoint(m.group(1), m.group("url"), line_no)
        for m in _ROUTER_PATH_PROP_RE.finditer(line):
            _add_endpoint("GET", m.group("url"), line_no)
        for m in _GENERIC_API_PATH_RE.finditer(line):
            _add_endpoint("GET", m.group("url"), line_no)

        # 2. Signing / crypto anchors.
        if len(signing_anchors) < MAX_FINDINGS_PER_CATEGORY:
            for symbol, category, pat in _SIGNING_PATTERNS:
                m = pat.search(line)
                if m:
                    key = (symbol, line_no)
                    if key not in seen_signing:
                        seen_signing.add(key)
                        start = max(0, m.start() - 40)
                        end = min(len(line), m.end() + 80)
                        anchor_entry: dict[str, Any] = {
                            "symbol": symbol,
                            "category": category,
                            "line": line_no,
                            "code_anchor": f"{artifact_ref}:L{line_no}",
                            "excerpt": _scrub_excerpt(line[start:end], line_raw_secrets),
                            "needs_followup": True,
                        }
                        if source_file:
                            anchor_entry["source_file"] = source_file
                        signing_anchors.append(anchor_entry)

        # 3. Dangerous DOM sinks.
        if len(dom_sinks) < MAX_FINDINGS_PER_CATEGORY:
            for sink_name, pat in _DOM_SINK_PATTERNS:
                m = pat.search(line)
                if m:
                    key = (sink_name, line_no)
                    if key not in seen_sinks:
                        seen_sinks.add(key)
                        start = max(0, m.start() - 40)
                        end = min(len(line), m.end() + 80)
                        sink_entry: dict[str, Any] = {
                            "sink": sink_name,
                            "line": line_no,
                            "code_anchor": f"{artifact_ref}:L{line_no}",
                            "excerpt": _scrub_excerpt(line[start:end], line_raw_secrets),
                            "needs_followup": True,
                        }
                        if source_file:
                            sink_entry["source_file"] = source_file
                        dom_sinks.append(sink_entry)

    return {
        "endpoints": endpoints,
        "signing_anchors": signing_anchors,
        "dom_sinks": dom_sinks,
        "secrets": secrets,
    }


def _merge_js_analysis(target: dict[str, Any], addition: dict[str, Any]) -> None:
    seen_ep = {(e["method"], e["path"]) for e in target["endpoints"]}
    for ep in addition["endpoints"]:
        key = (ep["method"], ep["path"])
        if key not in seen_ep and len(target["endpoints"]) < MAX_ENDPOINTS_PER_ARTIFACT:
            seen_ep.add(key)
            target["endpoints"].append(ep)
    for field in ("signing_anchors", "dom_sinks", "secrets"):
        for item in addition[field]:
            if len(target[field]) < MAX_FINDINGS_PER_CATEGORY:
                target[field].append(item)


def _analyze_sourcemap_dict(
    data: dict[str, Any],
    *,
    artifact_ref: str,
) -> dict[str, Any]:
    sources = data.get("sources") if isinstance(data.get("sources"), list) else []
    contents = (
        data.get("sourcesContent")
        if isinstance(data.get("sourcesContent"), list)
        else []
    )
    sourcemap_sources = [s for s in sources if isinstance(s, str)]
    merged: dict[str, Any] = {
        "endpoints": [],
        "signing_anchors": [],
        "dom_sinks": [],
        "secrets": [],
        "sourcemap_sources": sourcemap_sources,
    }
    for idx, src_content in enumerate(contents):
        if not isinstance(src_content, str) or not src_content.strip():
            continue
        src_name = (
            sources[idx]
            if idx < len(sources) and isinstance(sources[idx], str)
            else f"source_{idx}.js"
        )
        part = _analyze_js_text(
            src_content,
            artifact_ref=artifact_ref,
            source_file=src_name,
        )
        _merge_js_analysis(merged, part)
    return merged


def _find_line_number(lines: list[str], needle: str) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


def _extract_openapi_parameters(
    raw_params: list[Any],
    request_body: Any = None,
) -> list[dict[str, str]]:
    params: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    loc_map = {
        "path": "path",
        "query": "query",
        "header": "header",
        "cookie": "cookie",
        "body": "body",
        "formdata": "body",
    }
    for item in raw_params or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        raw_loc = str(item.get("in") or "").strip().lower()
        loc = loc_map.get(raw_loc)
        if not loc or not _PARAM_NAME_RE.fullmatch(name):
            continue
        if (name, loc) not in seen:
            seen.add((name, loc))
            params.append({"name": name, "location": loc})
    if isinstance(request_body, dict):
        content = request_body.get("content")
        if isinstance(content, dict):
            for media_obj in content.values():
                if not isinstance(media_obj, dict):
                    continue
                schema = media_obj.get("schema")
                props = schema.get("properties") if isinstance(schema, dict) else None
                if isinstance(props, dict):
                    for prop_name in props:
                        pname = str(prop_name).strip()
                        if _PARAM_NAME_RE.fullmatch(pname) and (pname, "body") not in seen:
                            seen.add((pname, "body"))
                            params.append({"name": pname, "location": "body"})
    return params[:32]


def _analyze_openapi(
    content_bytes: bytes,
    *,
    artifact_ref: str,
) -> dict[str, Any]:
    text = content_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    spec = _try_parse_json(content_bytes)
    if not isinstance(spec, dict):
        spec = _try_parse_yaml_openapi(content_bytes)
    if not isinstance(spec, dict):
        return {"endpoints": [], "signing_anchors": [], "dom_sinks": [], "secrets": []}

    base_path = ""
    if isinstance(spec.get("basePath"), str):
        base_path = spec["basePath"].rstrip("/")
    elif isinstance(spec.get("servers"), list) and spec["servers"]:
        first_server = spec["servers"][0]
        if isinstance(first_server, dict) and isinstance(first_server.get("url"), str):
            srv_url = first_server["url"].strip()
            if srv_url.startswith(("http://", "https://")):
                base_path = urlsplit(srv_url).path.rstrip("/")
            elif srv_url.startswith("/"):
                base_path = srv_url.rstrip("/")

    top_security = spec.get("security") if isinstance(spec.get("security"), list) else []
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    endpoints: list[dict[str, Any]] = []
    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(path_item, dict):
            continue
        full_path = f"{base_path}{raw_path}" if raw_path.startswith("/") else f"{base_path}/{raw_path}"
        if not full_path.startswith("/"):
            full_path = "/" + full_path
        line_no = _find_line_number(lines, raw_path)
        path_level_params = (
            path_item.get("parameters")
            if isinstance(path_item.get("parameters"), list)
            else []
        )
        for method_key, op in path_item.items():
            method_upper = str(method_key).upper()
            if method_upper not in HTTP_METHODS or not isinstance(op, dict):
                continue
            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            parameters = _extract_openapi_parameters(
                [*path_level_params, *op_params], op.get("requestBody")
            )
            security = op.get("security") if isinstance(op.get("security"), list) else top_security
            op_summary = str(op.get("summary") or op.get("operationId") or "").strip()
            route_kind = "declared_template" if "{" in full_path else "exact"
            endpoints.append(
                {
                    "method": method_upper,
                    "path": full_path,
                    "route_kind": route_kind,
                    "parameters": parameters,
                    "security": security,
                    "line": line_no,
                    "code_anchor": f"{artifact_ref}:L{line_no}",
                    "summary": (
                        f"OpenAPI {method_upper} {full_path}: {op_summary}"
                        if op_summary
                        else f"OpenAPI {method_upper} {full_path}"
                    ),
                    "needs_followup": False,
                }
            )
            if len(endpoints) >= MAX_ENDPOINTS_PER_ARTIFACT:
                break
        if len(endpoints) >= MAX_ENDPOINTS_PER_ARTIFACT:
            break
    return {"endpoints": endpoints, "signing_anchors": [], "dom_sinks": [], "secrets": []}


def _gql_type_label(type_obj: Any) -> str:
    if not isinstance(type_obj, dict):
        return "Unknown"
    kind = type_obj.get("kind")
    name = type_obj.get("name")
    of_type = type_obj.get("ofType")
    if kind == "NON_NULL":
        return f"{_gql_type_label(of_type)}!"
    if kind == "LIST":
        return f"[{_gql_type_label(of_type)}]"
    return str(name or kind or "Unknown")


def _analyze_graphql(
    content_bytes: bytes,
    *,
    source_url: str,
    artifact_ref: str,
) -> dict[str, Any]:
    text = content_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    operations: list[dict[str, Any]] = []
    parsed = _try_parse_json(content_bytes)
    schema = None
    if isinstance(parsed, dict):
        if isinstance(parsed.get("__schema"), dict):
            schema = parsed["__schema"]
        elif isinstance(parsed.get("data"), dict) and isinstance(
            parsed["data"].get("__schema"), dict
        ):
            schema = parsed["data"]["__schema"]

    if isinstance(schema, dict):
        root_types: dict[str, str] = {}
        for key, op_kind in (
            ("queryType", "query"),
            ("mutationType", "mutation"),
            ("subscriptionType", "subscription"),
        ):
            entry = schema.get(key)
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                root_types[entry["name"]] = op_kind
        if not root_types:
            root_types = {"Query": "query", "Mutation": "mutation"}
        types = schema.get("types") if isinstance(schema.get("types"), list) else []
        for type_def in types:
            if not isinstance(type_def, dict):
                continue
            type_name = type_def.get("name")
            if type_name not in root_types:
                continue
            op_kind = root_types[type_name]
            fields = type_def.get("fields") if isinstance(type_def.get("fields"), list) else []
            for field in fields:
                if not isinstance(field, dict) or not isinstance(field.get("name"), str):
                    continue
                fname = field["name"]
                args = []
                for arg in field.get("args") or []:
                    if isinstance(arg, dict) and isinstance(arg.get("name"), str):
                        args.append(
                            {
                                "name": arg["name"],
                                "type": _gql_type_label(arg.get("type")),
                            }
                        )
                line_no = _find_line_number(lines, f'"{fname}"')
                operations.append(
                    {
                        "operation_type": op_kind,
                        "field": fname,
                        "args": args,
                        "line": line_no,
                        "code_anchor": f"{artifact_ref}:L{line_no}",
                    }
                )
    else:
        # GraphQL SDL fallback.
        for block in _GQL_SDL_BLOCK_RE.finditer(text):
            op_kind = block.group(1).lower()
            block_start_line = text.count("\n", 0, block.start()) + 1
            body = block.group(2)
            for fm in _GQL_SDL_FIELD_RE.finditer(body):
                fname = fm.group(1)
                raw_args = fm.group(2) or ""
                args = [
                    {"name": am.group(1), "type": am.group(2)}
                    for am in _GQL_SDL_ARG_RE.finditer(raw_args)
                ]
                line_no = block_start_line + body.count("\n", 0, fm.start())
                operations.append(
                    {
                        "operation_type": op_kind,
                        "field": fname,
                        "args": args,
                        "line": line_no,
                        "code_anchor": f"{artifact_ref}:L{line_no}",
                    }
                )

    endpoints: list[dict[str, Any]] = []
    if operations:
        gql_path = urlsplit(source_url or "").path or "/graphql"
        if not gql_path.startswith("/"):
            gql_path = "/graphql"
        collected_params: list[dict[str, str]] = []
        seen_p: set[str] = set()
        for op in operations:
            for arg in op["args"]:
                aname = arg["name"]
                if _PARAM_NAME_RE.fullmatch(aname) and aname not in seen_p:
                    seen_p.add(aname)
                    collected_params.append({"name": aname, "location": "body"})
        op_names = [f"{op['operation_type']}.{op['field']}" for op in operations[:12]]
        endpoints.append(
            {
                "method": "POST",
                "path": gql_path,
                "route_kind": "exact",
                "parameters": collected_params[:32],
                "line": operations[0]["line"],
                "code_anchor": operations[0]["code_anchor"],
                "summary": f"GraphQL schema endpoint POST {gql_path} ({len(operations)} ops: {', '.join(op_names)})",
                "graphql_operations": operations,
                "needs_followup": False,
            }
        )
    return {
        "endpoints": endpoints,
        "graphql_operations": operations,
        "signing_anchors": [],
        "dom_sinks": [],
        "secrets": [],
    }


def _read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if offset >= len(data):
            raise ValueError("unexpected EOF in LEB128")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
    raise ValueError("LEB128 overflow")


def _parse_wasm_exports(data: bytes) -> list[dict[str, Any]]:
    if len(data) < 8 or data[:4] != b"\x00asm":
        return []
    kind_names = {0: "func", 1: "table", 2: "memory", 3: "global"}
    exports: list[dict[str, Any]] = []
    offset = 8
    length = len(data)
    while offset < length:
        section_id = data[offset]
        offset += 1
        try:
            section_size, offset = _read_uleb128(data, offset)
        except ValueError:
            break
        section_end = offset + section_size
        if section_end > length:
            break
        if section_id == 7:  # Export section
            pos = offset
            try:
                count, pos = _read_uleb128(data, pos)
                for _ in range(min(count, MAX_WASM_EXPORTS)):
                    name_len, pos = _read_uleb128(data, pos)
                    if pos + name_len + 1 > section_end:
                        break
                    name = data[pos : pos + name_len].decode("utf-8", errors="replace")
                    pos += name_len
                    export_kind = data[pos]
                    pos += 1
                    export_idx, pos = _read_uleb128(data, pos)
                    exports.append(
                        {
                            "name": name,
                            "kind": kind_names.get(export_kind, "unknown"),
                            "index": export_idx,
                        }
                    )
            except ValueError:
                break
        offset = section_end
    return exports


def _analyze_wasm(content_bytes: bytes, *, artifact_ref: str) -> dict[str, Any]:
    exports = _parse_wasm_exports(content_bytes)
    endpoints: list[dict[str, Any]] = []
    seen_ep: set[tuple[str, str]] = set()
    signing_anchors: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []

    for exp in exports:
        name = exp["name"]
        if any(
            kw in name.lower()
            for kw in ("sign", "hmac", "encrypt", "decrypt", "hash", "cipher", "token")
        ):
            signing_anchors.append(
                {
                    "symbol": name,
                    "category": "signing",
                    "line": 1,
                    "code_anchor": f"{artifact_ref}:L1",
                    "excerpt": f"wasm export {exp['kind']} {name}",
                    "needs_followup": True,
                }
            )

    raw_strings = _PRINTABLE_ASCII_RE.findall(content_bytes)[:MAX_WASM_STRINGS]
    for raw_s in raw_strings:
        s = raw_s.decode("ascii", errors="ignore")
        for m in _WASM_URL_OR_PATH_RE.finditer(s):
            norm, route_kind, params = _normalize_extracted_path(m.group(0))
            if norm and ("GET", norm) not in seen_ep and len(endpoints) < MAX_ENDPOINTS_PER_ARTIFACT:
                seen_ep.add(("GET", norm))
                endpoints.append(
                    {
                        "method": "GET",
                        "path": norm,
                        "route_kind": route_kind,
                        "parameters": params,
                        "line": 1,
                        "code_anchor": f"{artifact_ref}:L1",
                        "summary": f"WASM embedded route GET {norm}",
                        "needs_followup": False,
                    }
                )
        if len(secrets) < MAX_FINDINGS_PER_CATEGORY:
            for secret_kind, pat in _SECRET_PATTERNS:
                for m in pat.finditer(s):
                    raw_val = m.group(1)
                    if raw_val:
                        secrets.append(
                            {
                                "kind": secret_kind,
                                "redacted_value": _redact_secret_value(secret_kind, raw_val),
                                "line": 1,
                                "code_anchor": f"{artifact_ref}:L1",
                                "needs_followup": True,
                            }
                        )

    return {
        "endpoints": endpoints,
        "wasm_exports": exports,
        "signing_anchors": signing_anchors[:MAX_FINDINGS_PER_CATEGORY],
        "dom_sinks": [],
        "secrets": secrets[:MAX_FINDINGS_PER_CATEGORY],
    }


def analyze_artifact(
    kind: str,
    content_bytes: bytes,
    *,
    source_url: str,
    artifact_ref: str,
) -> dict[str, Any]:
    """Zero-token deterministic unpacker & static analyzer for a harvested artifact."""
    if kind not in ARTIFACT_KINDS:
        raise InvalidInput(f"unsupported static artifact kind: {kind!r}")
    sha256 = hashlib.sha256(content_bytes).hexdigest()
    result: dict[str, Any] = {
        "kind": kind,
        "source_url": source_url,
        "artifact_ref": artifact_ref,
        "sha256": sha256,
        "endpoints": [],
        "signing_anchors": [],
        "dom_sinks": [],
        "secrets": [],
        "sourcemap_sources": [],
        "sourcemap_url": None,
        "graphql_operations": [],
        "wasm_exports": [],
    }

    if kind == "js":
        text = content_bytes.decode("utf-8", errors="replace")
        js_out = _analyze_js_text(text, artifact_ref=artifact_ref)
        _merge_js_analysis(result, js_out)
        # Check for sourceMappingURL directive (inline base64 or external reference).
        sm_match = _SOURCEMAP_URL_RE.search(text)
        if sm_match:
            sm_ref = sm_match.group(1).strip()
            b64_match = _DATA_URI_B64_RE.match(sm_ref)
            if b64_match:
                result["sourcemap_url"] = "inline:data-uri"
                try:
                    decoded = base64.b64decode(b64_match.group(1))
                    sm_dict = json.loads(decoded.decode("utf-8"))
                    if isinstance(sm_dict, dict):
                        sm_out = _analyze_sourcemap_dict(
                            sm_dict, artifact_ref=artifact_ref
                        )
                        result["sourcemap_sources"] = sm_out["sourcemap_sources"]
                        _merge_js_analysis(result, sm_out)
                except Exception:
                    LOG.debug("failed to unpack inline sourcemap in %s", artifact_ref)
            else:
                result["sourcemap_url"] = sm_ref
    elif kind == "sourcemap":
        parsed = _try_parse_json(content_bytes)
        if isinstance(parsed, dict):
            sm_out = _analyze_sourcemap_dict(parsed, artifact_ref=artifact_ref)
            result["sourcemap_sources"] = sm_out["sourcemap_sources"]
            _merge_js_analysis(result, sm_out)
    elif kind == "openapi":
        oa_out = _analyze_openapi(content_bytes, artifact_ref=artifact_ref)
        _merge_js_analysis(result, oa_out)
    elif kind == "graphql":
        gql_out = _analyze_graphql(
            content_bytes, source_url=source_url, artifact_ref=artifact_ref
        )
        result["graphql_operations"] = gql_out.get("graphql_operations", [])
        _merge_js_analysis(result, gql_out)
    elif kind == "wasm":
        wasm_out = _analyze_wasm(content_bytes, artifact_ref=artifact_ref)
        result["wasm_exports"] = wasm_out.get("wasm_exports", [])
        _merge_js_analysis(result, wasm_out)

    return result


def _write_readonly_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid4().hex[:8]}.tmp"
    )
    try:
        tmp.write_bytes(data)
        os.chmod(tmp, 0o444)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _persist_artifact(
    artifact_root: Path,
    project_id: str,
    sha256: str,
    ext: str,
    content_bytes: bytes,
    metadata: dict[str, Any],
) -> tuple[Path, str, bool]:
    """Persist artifact and metadata JSON read-only (0o444), deduplicating by SHA-256.

    Returns ``(file_path, artifact_ref, already_existed)``.
    """
    rel_ref = f"{project_id}/{sha256[:2]}/{sha256}{ext}"
    file_path = artifact_root / project_id / sha256[:2] / f"{sha256}{ext}"
    meta_path = artifact_root / project_id / sha256[:2] / f"{sha256}.meta.json"
    if file_path.exists():
        return file_path, rel_ref, True
    _write_readonly_atomic(file_path, content_bytes)
    _write_readonly_atomic(
        meta_path,
        (json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
            "utf-8"
        ),
    )
    return file_path, rel_ref, False


def _origin_from_url(url: str) -> str | None:
    parsed = urlsplit(url or "")
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    host = parsed.hostname.lower()
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != default_port:
        return f"{scheme}://{authority}:{port}"
    return f"{scheme}://{authority}"


def _resolve_endpoint_target(source_url: str, raw_path: str) -> str | None:
    if raw_path.startswith(("http://", "https://")):
        return raw_path
    origin = _origin_from_url(source_url)
    if not origin:
        return None
    path = raw_path if raw_path.startswith("/") else "/" + raw_path
    return origin + path


def _host_is_in_scope(
    raw_host: str,
    declarations: dict[str, Any],
    intercept_rules: dict[str, Any],
) -> bool:
    try:
        hkind, normalized = host_name(raw_host)
    except ValueError:
        return False
    if intercept.evaluate_host(normalized, intercept_rules) == "block":
        return False
    return asset_scope.judge_host(hkind, normalized, declarations) == asset_scope.IN_SCOPE


def _upsert_material_observation(
    conn,
    project_id: str,
    realm: str,
    declarations: dict[str, Any],
    intercept_rules: dict[str, Any],
    *,
    target_url: str,
    method: str,
    route_kind: str,
    parameters: list[dict[str, str]],
    code_anchor: str,
    symbol: str | None,
    evidence_id: str,
    summary: str,
    extra_attrs: dict[str, Any],
) -> str | None:
    """Validate, scope-check, and upsert a ``static_material`` asset observation."""
    parsed = urlsplit(target_url)
    if not parsed.hostname or not _host_is_in_scope(
        parsed.hostname, declarations, intercept_rules
    ):
        return None

    valid_params = []
    for p in parameters[:32]:
        try:
            valid_params.append(ParameterInput.model_validate(p))
        except Exception:
            continue

    try:
        obs_input = ObservationInput(
            client_ref="static0",
            kind="endpoint",
            target=target_url,
            basis="static_material",
            material_ref=MaterialRef(
                path=code_anchor[:512],
                symbol=symbol[:256] if symbol else None,
                evidence_id=evidence_id[:128] if evidence_id else None,
            ),
            method=method.upper(),
            route_kind=route_kind if route_kind in ("exact", "declared_template") else "exact",
            summary=summary[:2000],
            parameters=valid_params,
        )
        topology = normalize(obs_input)
    except Exception:
        return None

    states = asset_scope.judge_topology(topology, declarations)
    ids = [asset_service.identity_id(conn, realm, item) for item in topology.identities]
    host_id = ids[topology.host_index]
    root_id = ids[topology.root_index] if topology.root_index is not None else None
    members = t.investigation_project_assets
    now = utc_now()

    for idx, (asset_id, identity) in enumerate(
        zip(ids, topology.identities, strict=True)
    ):
        existing = (
            conn.execute(
                select(members).where(
                    members.c.project_id == project_id,
                    members.c.asset_id == asset_id,
                )
            )
            .mappings()
            .one_or_none()
        )
        actual_host = asset_id if identity.kind in {"domain", "ip"} else host_id
        if existing:
            next_role = existing["role"]
            if idx == topology.target_index and existing["role"] != "observed":
                next_role = "material"
            update_vals: dict[str, Any] = {
                "role": next_role,
                "last_seen_at": now,
            }
            if states[idx] != asset_scope.UNKNOWN and existing["scope_status"] == asset_scope.UNKNOWN:
                update_vals["scope_status"] = states[idx]
            conn.execute(
                update(members)
                .where(members.c.pk_id == existing["pk_id"])
                .values(**update_vals)
            )
        else:
            conn.execute(
                mysql_insert(members)
                .values(
                    project_id=project_id,
                    asset_id=asset_id,
                    host_asset_id=actual_host,
                    root_asset_id=root_id,
                    domain_level=None,
                    role="material" if idx == topology.target_index else "derived",
                    scope_status=states[idx],
                    first_seen_at=now,
                    last_seen_at=now,
                )
                .on_duplicate_key_update(pk_id=members.c.pk_id)
            )

    for src, dst, rel_kind in topology.relations:
        asset_service.ensure_link(
            conn,
            t.investigation_asset_relations,
            id=asset_service.new_id("ar"),
            project_id=project_id,
            src_asset_id=ids[src],
            dst_asset_id=ids[dst],
            kind=rel_kind,
            basis="identity_v1",
        )

    target_asset_id = ids[topology.target_index]
    observation_id = asset_service.new_id("o")
    material_ref_dict = obs_input.material_ref.model_dump(exclude_none=True)
    carried = asset_service.carried_attrs(
        conn,
        project_id,
        target_asset_id,
        material_ref=material_ref_dict,
    )
    attrs = {
        "source_kind": "material_surface",
        "basis": "static_material",
        "method": method.upper(),
        "parameters": [p.model_dump() for p in valid_params],
        "material_ref": material_ref_dict,
        **carried,
        **extra_attrs,
    }
    conn.execute(
        mysql_insert(t.investigation_asset_observations).values(
            id=observation_id,
            project_id=project_id,
            asset_id=target_asset_id,
            run_id=SYSTEM_RUN_ID,
            attempt=0,
            intent_id=SYSTEM_RUN_ID,
            source_kind="material_surface",
            summary=summary[:2000],
            attributes_json=attrs,
            created_at=now,
        )
    )
    return observation_id


def _load_project_flags(conn, project_id: str) -> dict[str, bool | str] | None:
    row = conn.execute(
        select(t.investigation_projects.c.capability_flags_json).where(
            t.investigation_projects.c.project_id == project_id
        )
    ).scalar_one_or_none()
    if isinstance(row, dict):
        return row
    if isinstance(row, (str, bytes, bytearray)):
        try:
            parsed = json.loads(row)
        except (ValueError, TypeError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _lock_project_row(conn, project_id: str) -> None:
    """Acquire the shared project row lock when the parent ``projects`` table exists."""
    if conn.dialect.name == "sqlite" and not sa_inspect(conn).has_table(t.projects.name):
        return
    try:
        repo.scope(conn, project_id, lock=True)
    except LookupError:
        return


def _has_harvester_cursor_column(conn) -> bool:
    if conn.dialect.name != "sqlite":
        return True
    try:
        cols = {
            col["name"]
            for col in sa_inspect(conn).get_columns(t.investigation_projects.name)
        }
        return "static_harvester_rowid" in cols
    except Exception:
        return False


def _read_harvester_cursor(conn, project_id: str, *, has_column: bool) -> int:
    if not has_column:
        return 0
    row = conn.execute(
        select(t.investigation_projects.c.static_harvester_rowid)
        .where(t.investigation_projects.c.project_id == project_id)
        .with_for_update()
    ).scalar_one_or_none()
    return int(row or 0)


def _read_exchange_resp_bytes(
    project_traffic_dir: Path,
    inline_body: bytes | None,
    blob_hash: str | None,
) -> bytes:
    if blob_hash and _SHA256_RE.fullmatch(blob_hash):
        blob_path = project_traffic_dir / "blobs" / blob_hash[:2] / blob_hash
        if not blob_path.is_symlink() and blob_path.is_file():
            try:
                data = blob_path.read_bytes()
                if hashlib.sha256(data).hexdigest() == blob_hash:
                    return data
            except OSError:
                pass
    return bytes(inline_body or b"")


def read_pending_static_exchanges(
    project_id: str,
    *,
    last_rowid: int = 0,
    traffic_root: str | Path | None = None,
    max_items: int = 100,
) -> list[dict[str, Any]]:
    """Read pending traffic exchanges, load blobs, and run static analysis outside DB transactions."""
    _validate_project_id(project_id)
    if max_items < 1:
        raise InvalidInput("max_items must be >= 1")

    t_root = Path(traffic_root) if traffic_root is not None else traffic.root()
    if t_root is None:
        return []

    project_traffic_dir = t_root / project_id
    index_path = project_traffic_dir / "index.sqlite"
    if not index_path.is_file():
        return []

    scan_limit = min(max(int(max_items) * 5, 200), 2000)
    t_conn = sqlite3.connect(index_path, timeout=5)
    t_conn.execute("PRAGMA query_only=ON")
    with closing(t_conn):
        rows = t_conn.execute(
            "SELECT e.rowid, e.id, e.host, e.url, e.status, e.content_type, "
            "b.resp_body, b.resp_blob "
            "FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id "
            "WHERE e.rowid > ? "
            "ORDER BY e.rowid ASC "
            "LIMIT ?",
            (int(last_rowid or 0), scan_limit),
        ).fetchall()

    items: list[dict[str, Any]] = []
    analysis_cache: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rowid, exchange_id, row_host, url, status, content_type, resp_body, resp_blob in rows:
        status_int = int(status or 0)
        url_str = url or ""
        ct_str = content_type or ""
        item: dict[str, Any] = {
            "rowid": int(rowid),
            "exchange_id": exchange_id,
            "host": row_host or "",
            "url": url_str,
            "status": status_int,
            "content_type": ct_str,
            "kind": None,
        }
        if 200 <= status_int < 300:
            body = _read_exchange_resp_bytes(project_traffic_dir, resp_body, resp_blob)
            kind = classify_artifact(url_str, ct_str, body)
            if kind is not None:
                sha256 = hashlib.sha256(body).hexdigest()
                url_path = urlsplit(url_str).path
                ext = _extension_for(kind, body, url_path)
                rel_ref = f"{project_id}/{sha256[:2]}/{sha256}{ext}"
                cache_key = (kind, sha256, url_str)
                analysis = analysis_cache.get(cache_key)
                if analysis is None:
                    analysis = analyze_artifact(
                        kind,
                        body,
                        source_url=url_str,
                        artifact_ref=rel_ref,
                    )
                    analysis_cache[cache_key] = analysis
                item.update(
                    {
                        "kind": kind,
                        "body": body,
                        "sha256": sha256,
                        "ext": ext,
                        "artifact_ref": rel_ref,
                        "analysis": analysis,
                    }
                )
        items.append(item)
    return items


def harvest_from_traffic(
    conn,
    project_id: str,
    *,
    traffic_root: str | Path | None = None,
    artifact_root: str | Path | None = None,
    flags: dict[str, bool | str] | None = None,
    max_items: int = 100,
    preloaded_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Harvest static artifacts from recorded project traffic and upsert asset observations.

    Respects ``capability_flags['static_harvester']`` and processes ``in_scope``
    hosts only. Deduplicates artifacts by SHA-256 and persists read-only files
    (``0o444``) under ``<artifact_root>/<project_id>/<sha256[:2]>/<sha256><ext>``.
    Tracks progress incrementally via ``investigation_projects.static_harvester_rowid``
    so already-processed exchanges are never rescanned. Callers may pass
    ``preloaded_items`` from :func:`read_pending_static_exchanges` to keep SQLite,
    blob reads, and static analysis outside the MySQL transaction.
    """
    _validate_project_id(project_id)
    if max_items < 1:
        raise InvalidInput("max_items must be >= 1")

    _lock_project_row(conn, project_id)
    has_cursor_col = _has_harvester_cursor_column(conn)
    start_rowid = _read_harvester_cursor(conn, project_id, has_column=has_cursor_col)

    effective_flags = flags if flags is not None else _load_project_flags(conn, project_id)
    if not capability_flags.is_enabled(effective_flags, "static_harvester"):
        return {
            "enabled": False,
            "harvested": 0,
            "skipped_out_of_scope": 0,
            "deduplicated": 0,
            "observations_created": 0,
            "last_rowid": start_rowid,
            "artifacts": [],
            "findings_summary": {
                "routes": 0,
                "signing_anchors": 0,
                "dom_sinks": 0,
                "secrets": 0,
            },
        }

    if preloaded_items is not None:
        items = [
            item for item in preloaded_items if int(item.get("rowid") or 0) > start_rowid
        ]
    else:
        t_root = Path(traffic_root) if traffic_root is not None else traffic.root()
        if t_root is None:
            return {
                "enabled": True,
                "harvested": 0,
                "skipped_out_of_scope": 0,
                "deduplicated": 0,
                "observations_created": 0,
                "last_rowid": start_rowid,
                "artifacts": [],
                "findings_summary": {
                    "routes": 0,
                    "signing_anchors": 0,
                    "dom_sinks": 0,
                    "secrets": 0,
                },
            }

        project_traffic_dir = t_root / project_id
        index_path = project_traffic_dir / "index.sqlite"
        if not index_path.is_file():
            return {
                "enabled": True,
                "harvested": 0,
                "skipped_out_of_scope": 0,
                "deduplicated": 0,
                "observations_created": 0,
                "last_rowid": start_rowid,
                "artifacts": [],
                "findings_summary": {
                    "routes": 0,
                    "signing_anchors": 0,
                    "dom_sinks": 0,
                    "secrets": 0,
                },
            }

        items = read_pending_static_exchanges(
            project_id,
            last_rowid=start_rowid,
            traffic_root=t_root,
            max_items=max_items,
        )

    if not items:
        return {
            "enabled": True,
            "harvested": 0,
            "skipped_out_of_scope": 0,
            "deduplicated": 0,
            "observations_created": 0,
            "last_rowid": start_rowid,
            "artifacts": [],
            "findings_summary": {
                "routes": 0,
                "signing_anchors": 0,
                "dom_sinks": 0,
                "secrets": 0,
            },
        }

    a_root = Path(artifact_root) if artifact_root is not None else default_artifact_root()
    declarations = asset_scope.load_declarations(conn, project_id)
    intercept_rules = intercept.load_rules(conn)
    realm = asset_service.asset_realm(conn, project_id)

    harvested = 0
    skipped_out_of_scope = 0
    deduplicated = 0
    observations_created = 0
    seen_hashes: set[str] = set()
    artifacts_out: list[dict[str, Any]] = []
    totals = {"routes": 0, "signing_anchors": 0, "dom_sinks": 0, "secrets": 0}
    max_processed_rowid = start_rowid

    for item in items:
        if harvested >= max_items:
            break
        rowid = int(item.get("rowid") or 0)
        if rowid > max_processed_rowid:
            max_processed_rowid = rowid

        status_int = int(item.get("status") or 0)
        if not (200 <= status_int < 300):
            continue

        exchange_id = item.get("exchange_id") or ""
        row_host = item.get("host") or ""
        url = item.get("url") or ""
        content_type = item.get("content_type") or ""
        raw_host = row_host.strip() or (urlsplit(url).hostname or "")
        if not raw_host or not _host_is_in_scope(raw_host, declarations, intercept_rules):
            skipped_out_of_scope += 1
            continue

        kind = item.get("kind")
        if kind is None:
            continue

        body = bytes(item.get("body") or b"")
        sha256 = item.get("sha256") or hashlib.sha256(body).hexdigest()
        if sha256 in seen_hashes:
            deduplicated += 1
            continue
        seen_hashes.add(sha256)

        url_path = urlsplit(url).path
        ext = item.get("ext") or _extension_for(kind, body, url_path)
        rel_ref = item.get("artifact_ref") or f"{project_id}/{sha256[:2]}/{sha256}{ext}"

        analysis = item.get("analysis")
        if analysis is None:
            analysis = analyze_artifact(
                kind,
                body,
                source_url=url,
                artifact_ref=rel_ref,
            )

        # Metadata JSON is strictly secret-free (only counts & structural summaries).
        meta_payload = {
            "sha256": sha256,
            "kind": kind,
            "source_url": url,
            "exchange_id": exchange_id,
            "content_type": content_type,
            "byte_length": len(body),
            "artifact_ref": rel_ref,
            "harvested_at": utc_now().isoformat(),
            "counts": {
                "endpoints": len(analysis["endpoints"]),
                "signing_anchors": len(analysis["signing_anchors"]),
                "dom_sinks": len(analysis["dom_sinks"]),
                "secrets": len(analysis["secrets"]),
                "sourcemap_sources": len(analysis["sourcemap_sources"]),
                "graphql_operations": len(analysis["graphql_operations"]),
                "wasm_exports": len(analysis["wasm_exports"]),
            },
        }
        file_path, artifact_ref, existed = _persist_artifact(
            a_root, project_id, sha256, ext, body, meta_payload
        )
        if existed:
            deduplicated += 1
            continue

        harvested += 1
        totals["routes"] += len(analysis["endpoints"])
        totals["signing_anchors"] += len(analysis["signing_anchors"])
        totals["dom_sinks"] += len(analysis["dom_sinks"])
        totals["secrets"] += len(analysis["secrets"])

        # Upsert each extracted endpoint as a static_material observation.
        artifact_obs_ids: list[str] = []
        for ep in analysis["endpoints"]:
            target_url = _resolve_endpoint_target(url, ep["path"])
            if not target_url:
                continue
            extra = {
                "artifact_ref": artifact_ref,
                "artifact_sha256": sha256,
                "artifact_kind": kind,
                "needs_followup": bool(ep.get("needs_followup", False)),
            }
            if ep.get("security"):
                extra["security"] = ep["security"]
            if ep.get("source_file"):
                extra["source_file"] = ep["source_file"]
            if ep.get("graphql_operations"):
                extra["graphql_operations"] = ep["graphql_operations"]
            obs_id = _upsert_material_observation(
                conn,
                project_id,
                realm,
                declarations,
                intercept_rules,
                target_url=target_url,
                method=ep["method"],
                route_kind=ep["route_kind"],
                parameters=ep.get("parameters") or [],
                code_anchor=ep["code_anchor"],
                symbol=ep.get("source_file") or kind,
                evidence_id=exchange_id,
                summary=ep["summary"],
                extra_attrs=extra,
            )
            if obs_id:
                artifact_obs_ids.append(obs_id)
                observations_created += 1

        # If signing anchors, DOM sinks, or redacted secrets were discovered,
        # attach a needs_followup=True static_material observation on the artifact URL.
        has_followup_findings = bool(
            analysis["signing_anchors"] or analysis["dom_sinks"] or analysis["secrets"]
        )
        if has_followup_findings:
            clean_source_url = url.split("#", 1)[0].split("?", 1)[0]
            first_anchor = (
                (analysis["signing_anchors"] or analysis["dom_sinks"] or analysis["secrets"])[0][
                    "code_anchor"
                ]
            )
            finding_parts = []
            if analysis["signing_anchors"]:
                syms = sorted({a["symbol"] for a in analysis["signing_anchors"]})
                finding_parts.append(f"signing/crypto({', '.join(syms[:5])})")
            if analysis["dom_sinks"]:
                sinks = sorted({s["sink"] for s in analysis["dom_sinks"]})
                finding_parts.append(f"dom_sinks({', '.join(sinks[:5])})")
            if analysis["secrets"]:
                kinds = sorted({s["kind"] for s in analysis["secrets"]})
                finding_parts.append(f"redacted_secrets({', '.join(kinds[:5])})")
            summary = f"Static artifact followup [{kind}]: " + "; ".join(finding_parts)
            obs_id = _upsert_material_observation(
                conn,
                project_id,
                realm,
                declarations,
                intercept_rules,
                target_url=clean_source_url,
                method="GET",
                route_kind="exact",
                parameters=[],
                code_anchor=first_anchor,
                symbol=f"{kind}_static_findings",
                evidence_id=exchange_id,
                summary=summary,
                extra_attrs={
                    "artifact_ref": artifact_ref,
                    "artifact_sha256": sha256,
                    "artifact_kind": kind,
                    "needs_followup": True,
                    "signing_anchors": analysis["signing_anchors"],
                    "dom_sinks": analysis["dom_sinks"],
                    "secrets": analysis["secrets"],
                },
            )
            if obs_id:
                artifact_obs_ids.append(obs_id)
                observations_created += 1

        artifacts_out.append(
            {
                "kind": kind,
                "sha256": sha256,
                "source_url": url,
                "exchange_id": exchange_id,
                "artifact_ref": artifact_ref,
                "stored_path": str(file_path),
                "observation_ids": artifact_obs_ids,
                "analysis": analysis,
            }
        )

    if observations_created > 0:
        asset_service.changed(conn, project_id)

    if has_cursor_col and max_processed_rowid > start_rowid:
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == project_id)
            .values(static_harvester_rowid=max_processed_rowid)
        )

    return {
        "enabled": True,
        "harvested": harvested,
        "skipped_out_of_scope": skipped_out_of_scope,
        "deduplicated": deduplicated,
        "observations_created": observations_created,
        "last_rowid": max_processed_rowid,
        "artifacts": artifacts_out,
        "findings_summary": totals,
    }
