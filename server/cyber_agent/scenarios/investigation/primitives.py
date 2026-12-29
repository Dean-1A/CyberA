"""First-class Attack Primitive Graph & Reactive Chain Matcher (P3-C1).

Backed by ``investigation_primitives``. Active primitives are persistent project
loot/capabilities that never cold-fold, strictly redact plaintext credentials
before persistence, deduplicate by ``(project_id, kind, subtype, fingerprint)``,
and reactively match cross-stage attack chains to emit high-priority
``chain_opportunity`` planning events.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, ValidationError, model_validator
from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, ResourceMissing, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import capability_flags
from cyber_agent.scenarios.investigation.models import StrictModel

PRIMITIVES = t.investigation_primitives
PLANNING_EVENTS = t.investigation_planning_events
PROJECTS = t.investigation_projects
ASSETS = t.investigation_assets
PROJECT_ASSETS = t.investigation_project_assets
FACT_ASSETS = t.investigation_fact_assets
DAST_IDENTITIES = t.investigation_dast_identities

PRIMITIVE_KINDS = frozenset(
    {
        "credential_or_secret",
        "capability_gadget",
        "domain_object_pool",
        "environment_constraint",
    }
)
PRIMITIVE_STATUSES = frozenset({"active", "superseded", "invalidated"})

# Metadata-only attribute keys whose values are structural descriptors rather
# than raw secret literals (free-text secret patterns are still scrubbed).
_NON_SECRET_METADATA_KEYS = frozenset(
    {
        "account_slot",
        "auth_scheme",
        "auth_type",
        "cookie_name",
        "cookie_names",
        "credential_kind",
        "credential_type",
        "header_name",
        "identity_ref",
        "published_version",
        "role",
        "scope",
        "secret_name",
        "secret_type",
        "token_type",
    }
)

_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "auth_header",
    "bearer",
    "jwt",
    "session_id",
    "sessionid",
    "api_key",
    "apikey",
    "private_key",
    "access_key",
    "csrf",
    "xsrf",
    "credential",
    "raw_auth",
)

_SENSITIVE_HEADER_TOKENS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "api-key",
    "apikey",
    "session",
    "csrf",
    "xsrf",
    "passwd",
    "password",
    "credential",
)

_SET_COOKIE_ATTRS = frozenset(
    {
        "path",
        "domain",
        "expires",
        "max-age",
        "secure",
        "httponly",
        "samesite",
        "priority",
        "partitioned",
    }
)

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")
_AUTH_HEADER_RE = re.compile(
    r"(?im)\b((?:Proxy-)?Authorization\s*:\s*)(?:(Bearer|Basic|Token|Digest|ApiKey)\s+)?([^\r\n,;]+)"
)
_BEARER_BASIC_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+([^\s,;\"'<>]{8,})"
)
_COOKIE_HEADER_RE = re.compile(r"(?im)\b((?:Set-)?Cookie\s*:\s*)([^\r\n,]+)")
_KNOWN_TOKEN_RE = re.compile(
    r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,})\b"
)
_INLINE_SECRET_RE = re.compile(
    r"(?i)(['\"]?\b(?:password|passwd|pwd|client_secret|secret_key|secret|api_key|apikey"
    r"|access_token|refresh_token|id_token|auth_token|session_id|sessionid|jsessionid"
    r"|phpsessid|csrftoken|csrf_token|xsrf_token|token|cookie|sid)\b['\"]?"
    r"\s*[:=]\s*)(['\"]?)([^'\"\s&;,\)\]}]+)\2"
)

_INTERNAL_SUFFIXES = (
    ".internal",
    ".local",
    ".localhost",
    ".lan",
    ".corp",
    ".intranet",
    ".home",
    ".svc",
    ".cluster.local",
    ".localdomain",
    ".private",
)
_INTERNAL_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)
_HOST_PORT_TEXT_RE = re.compile(
    r"(?i)(?:https?://)?(\[[0-9a-f:]+\]|[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?):(\d{1,5})\b"
)
_ADMIN_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:admin|administrator|manage|manager|management|internal|console"
    r"|actuator|backoffice|backstage|ops|sysadmin|superuser|staff|dashboard"
    r"|controlpanel|druid|nacos|kibana|grafana)(?:/|$|\?|\.)"
)
_ADMIN_HOST_PREFIXES = (
    "admin.",
    "manage.",
    "manager.",
    "console.",
    "internal.",
    "ops.",
    "backoffice.",
    "staff.",
)
_UPLOAD_EXEC_PATH_RE = re.compile(
    r"(?i)(?:\.(?:php|phtml|jsp|jspx|asp|aspx|cgi|py|rb)(?:$|\?)"
    r"|(?:^|/)(?:include|render|template|exec|eval|uploads|static|files|view|import)(?:/|$|\?))"
)
_FILE_READ_CONFIG_PATH_RE = re.compile(
    r"(?i)(?:(?:^|/)(?:config|configs|env|actuator|debug|settings|download|export"
    r"|backup|jwt|auth|login|sign|token)(?:/|$|\?)"
    r"|\.(?:env|yml|yaml|properties|ini|conf|xml|pem|key)(?:$|\?))"
)
_UPLOAD_GADGET_SUBTYPES = frozenset(
    {"file_upload_path", "file_upload", "arbitrary_file_write", "file_write"}
)
_READ_GADGET_SUBTYPES = frozenset(
    {"arbitrary_file_read", "file_read", "lfi", "local_file_inclusion", "path_traversal"}
)
_UPLOAD_TARGET_KEYWORDS = (
    "lfi",
    "include",
    "template",
    "exec",
    "eval",
    "php",
    "jsp",
    "aspx",
    "webroot",
    "upload",
    "static",
    "render",
    "ssti",
    "deserial",
)
_READ_TARGET_KEYWORDS = (
    "config",
    "env",
    "secret",
    "key",
    "jwt",
    "signing",
    "webroot",
    "source",
    "proc",
    "credential",
    "actuator",
    "database",
    "backup",
)
_INTERNAL_POOL_SUBTYPES = frozenset(
    {
        "internal_host",
        "internal_service",
        "internal_endpoint",
        "host_port",
        "network_target",
        "service_address",
    }
)


@dataclass(frozen=True)
class ChainOpportunity:
    """Deterministic cross-stage attack chain opportunity emitted by the matcher."""

    opportunity_key: str
    rule: str
    title: str
    summary: str
    primitive_ids: tuple[str, ...]
    asset_ids: tuple[str, ...]
    source_fact_ids: tuple[str, ...]
    recommended_action: str
    priority: int = 9
    emitted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "opportunity_key": self.opportunity_key,
            "rule": self.rule,
            "title": self.title,
            "summary": self.summary,
            "primitive_ids": list(self.primitive_ids),
            "asset_ids": list(self.asset_ids),
            "source_fact_ids": list(self.source_fact_ids),
            "recommended_action": self.recommended_action,
            "priority": self.priority,
            "emitted": self.emitted,
        }


def _already_redacted(value: str) -> bool:
    stripped = value.strip()
    return stripped.startswith("<redacted:") and stripped.endswith(">")


def redact_secret_value(value: str, *, label: str = "secret") -> str:
    """Replace a raw secret literal with a deterministic non-reversible reference."""
    if _already_redacted(value):
        return value
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"<redacted:{label}:len={len(value)}:sha256={digest}>"


def _redact_cookie_header_value(raw: str, *, is_set_cookie: bool = False) -> str:
    parts = [part.strip() for part in raw.split(";") if part.strip()]
    redacted_parts: list[str] = []
    for index, part in enumerate(parts):
        if "=" not in part:
            redacted_parts.append(part)
            continue
        name, val = part.split("=", 1)
        clean_name = name.strip()
        if is_set_cookie and index > 0 and clean_name.lower() in _SET_COOKIE_ATTRS:
            redacted_parts.append(f"{clean_name}={val.strip()}")
        else:
            redacted_parts.append(
                f"{clean_name}={redact_secret_value(val.strip(), label='cookie')}"
            )
    return "; ".join(redacted_parts)


def redact_text(text: str) -> str:
    """Scrub plaintext credentials, cookies, tokens, and auth headers from free text."""
    if not text:
        return text

    result = _PEM_KEY_RE.sub(
        lambda m: redact_secret_value(m.group(0), label="private_key"),
        text,
    )
    result = _COOKIE_HEADER_RE.sub(
        lambda m: m.group(1)
        + _redact_cookie_header_value(
            m.group(2), is_set_cookie=m.group(1).lower().startswith("set-cookie")
        ),
        result,
    )
    result = _AUTH_HEADER_RE.sub(
        lambda m: (
            m.group(0)
            if _already_redacted(m.group(3).strip())
            else (
                f"{m.group(1)}{m.group(2)} {redact_secret_value(m.group(3).strip(), label='token')}"
                if m.group(2)
                else f"{m.group(1)}{redact_secret_value(m.group(3).strip(), label='auth_header')}"
            )
        ),
        result,
    )
    result = _JWT_RE.sub(
        lambda m: redact_secret_value(m.group(0), label="jwt"),
        result,
    )
    result = _BEARER_BASIC_RE.sub(
        lambda m: m.group(0)
        if _already_redacted(m.group(2))
        else f"{m.group(1)} {redact_secret_value(m.group(2), label='token')}",
        result,
    )
    result = _KNOWN_TOKEN_RE.sub(
        lambda m: redact_secret_value(m.group(0), label="token"),
        result,
    )

    def _replace_inline(match: re.Match[str]) -> str:
        prefix, quote, value = match.group(1), match.group(2), match.group(3)
        start = match.start()
        if start >= 10 and result[start - 10 : start] == "<redacted:":
            return match.group(0)
        if _already_redacted(value) or "<redacted:" in value:
            return match.group(0)
        key_lower = prefix.lower()
        label = (
            "cookie"
            if "cookie" in key_lower or "sess" in key_lower or "sid" in key_lower
            else "password"
            if "pass" in key_lower or "pwd" in key_lower
            else "token"
            if "token" in key_lower or "csrf" in key_lower or "xsrf" in key_lower
            else "secret"
        )
        return f"{prefix}{quote}{redact_secret_value(value, label=label)}{quote}"

    return _INLINE_SECRET_RE.sub(_replace_inline, result)


def _normalize_key(key: str) -> str:
    return re.sub(r"[\s\-]+", "_", key.strip().lower())


def _sensitive_label_for_key(key: str) -> str | None:
    norm = _normalize_key(key)
    if norm in _NON_SECRET_METADATA_KEYS:
        return None
    if norm == "sid" or norm.endswith("_sid"):
        return "cookie"
    for token in _SENSITIVE_KEY_TOKENS:
        if token in norm:
            if "cookie" in norm or "session" in norm:
                return "cookie"
            if "pass" in norm or "pwd" in norm:
                return "password"
            if "token" in norm or "jwt" in norm or "bearer" in norm:
                return "token"
            if "authorization" in norm or "auth_header" in norm:
                return "auth_header"
            return "secret"
    return None


def _redact_sensitive_value(value: Any, *, label: str) -> Any:
    if isinstance(value, str):
        if label == "cookie" and "=" in value:
            return _redact_cookie_header_value(value, is_set_cookie=False)
        return redact_secret_value(value, label=label)
    if isinstance(value, dict):
        return {
            str(k): _redact_sensitive_value(v, label=label)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_sensitive_value(item, label=label) for item in value]
    return value


def _redact_headers_mapping(headers: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for raw_k, raw_v in headers.items():
        key_str = str(raw_k)
        key_lower = key_str.lower()
        if any(tok in key_lower for tok in _SENSITIVE_HEADER_TOKENS):
            if "cookie" in key_lower and isinstance(raw_v, str):
                cleaned[key_str] = _redact_cookie_header_value(
                    raw_v, is_set_cookie=key_lower == "set-cookie"
                )
            else:
                cleaned[key_str] = _redact_sensitive_value(raw_v, label="auth_header")
        else:
            cleaned[key_str] = redact_attributes(raw_v)
    return cleaned


def redact_attributes(value: Any) -> Any:
    """Recursively scrub sensitive credentials from primitive attribute structures."""
    if value is None:
        return {}
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_attributes(item) for item in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            key_str = str(raw_k)
            norm = _normalize_key(key_str)
            if norm in {"headers", "request_headers", "response_headers"} and isinstance(
                raw_v, dict
            ):
                cleaned[key_str] = _redact_headers_mapping(raw_v)
                continue
            sensitive_label = _sensitive_label_for_key(key_str)
            if sensitive_label is not None:
                cleaned[key_str] = _redact_sensitive_value(
                    raw_v, label=sensitive_label
                )
            else:
                cleaned[key_str] = redact_attributes(raw_v)
        return cleaned
    return value


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _compute_fingerprint(
    *,
    kind: str,
    subtype: str,
    account_slot: str | None,
    asset_id: str | None,
    summary: str,
    attributes: dict[str, Any],
) -> str:
    payload = {
        "kind": kind,
        "subtype": subtype,
        "account_slot": account_slot,
        "asset_id": asset_id,
        "summary": " ".join(summary.strip().lower().split()),
        "attributes": attributes,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _next_primitive_id(conn, project_id: str) -> str:
    existing_ids = conn.scalars(
        select(PRIMITIVES.c.id).where(PRIMITIVES.c.project_id == project_id)
    ).all()
    max_num = 0
    for pid in existing_ids:
        match = re.fullmatch(r"p(\d+)", str(pid))
        if match:
            max_num = max(max_num, int(match.group(1)))
    return f"p{max_num + 1:03d}"


def _is_missing_schema_error(exc: BaseException) -> bool:
    if not isinstance(exc, (OperationalError, ProgrammingError)):
        return False
    orig = getattr(exc, "orig", None)
    args = getattr(orig, "args", ()) if orig is not None else ()
    if args and isinstance(args[0], int):
        return args[0] in (1146, 1054)
    msg = str(orig if orig is not None else exc).lower()
    return "no such table" in msg or "no such column" in msg


def _lock_project_row(conn, project_id: str) -> None:
    """Lock the shared project row before sequential ID allocation, dedup, or JSON RMW."""
    from cyber_agent.scenarios.investigation import repository as repo

    try:
        repo.scope(conn, project_id, lock=True)
        return
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
    try:
        conn.execute(
            select(PROJECTS.c.project_id)
            .where(PROJECTS.c.project_id == project_id)
            .with_for_update()
        ).first()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise


def _parse_json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return {}
    return value if isinstance(value, dict) else {}


def _parse_json_list(value: Any) -> list[Any]:
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return []
    return list(value) if isinstance(value, list) else []


def _is_printable_ascii(value: str) -> bool:
    return value.isascii() and not any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _require_ascii_id(value: str, field: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str):
        raise InvalidInput(f"{field} must be a non-empty ASCII string (<= {max_len} chars)")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_len or not _is_printable_ascii(cleaned):
        raise InvalidInput(
            f"{field} must be a non-empty printable ASCII string (<= {max_len} chars)"
        )
    return cleaned


def _normalize_optional_ascii_id(
    value: str | None, field: str, *, max_len: int, upper: bool = False
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise InvalidInput(f"{field} must be a printable ASCII string (<= {max_len} chars)")
    cleaned = value.strip()
    if not cleaned:
        return None
    if upper:
        cleaned = cleaned.upper()
    if len(cleaned) > max_len or not _is_printable_ascii(cleaned):
        raise InvalidInput(
            f"{field} must be a printable ASCII string (<= {max_len} chars)"
        )
    return cleaned


def _normalize_subtype(subtype: str) -> str:
    """Normalize primitive subtype to printable ASCII <= 64 chars for MySQL ascii_bin."""
    if not isinstance(subtype, str):
        raise InvalidInput("primitive subtype must be 1..64 characters")
    cleaned = subtype.strip()
    if not cleaned or len(cleaned) > 64:
        raise InvalidInput("primitive subtype must be 1..64 characters")
    if _is_printable_ascii(cleaned):
        return cleaned
    # Deterministic ASCII normalization so non-ASCII/Chinese LLM subtypes never hit MySQL 1267/1366.
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", cleaned).strip("_.-").lower()
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]
    if slug:
        return f"{slug[:48]}_{digest}"
    return f"sub_{digest}"


def _public_primitive(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "kind": row["kind"],
        "subtype": row["subtype"],
        "account_slot": row.get("account_slot"),
        "asset_id": row.get("asset_id"),
        "source_fact_id": row.get("source_fact_id"),
        "source_traffic_id": row.get("source_traffic_id"),
        "fingerprint": row["fingerprint"],
        "summary": row["summary"],
        "attributes": _parse_json_dict(row.get("attributes_json")),
        "verified_targets": _parse_json_list(row.get("verified_targets_json")),
        "status": row["status"],
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


def _dedup_preserve(items: list[str] | tuple[str, ...] | None) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items or ():
        text = str(item).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def _load_project_flags(
    conn, project_id: str, *, project: Any = None
) -> dict[str, bool | str]:
    project_caps = getattr(project, "capabilities", None) if project is not None else None
    try:
        raw = conn.execute(
            select(PROJECTS.c.capability_flags_json).where(
                PROJECTS.c.project_id == project_id
            )
        ).scalar_one_or_none()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        raw = None
    return capability_flags.resolve(raw, project_capabilities=project_caps)


def record_primitive(
    conn,
    project_id: str,
    *,
    kind: str,
    subtype: str,
    summary: str,
    attributes: dict[str, Any] | None = None,
    account_slot: str | None = None,
    asset_id: str | None = None,
    source_fact_id: str | None = None,
    source_traffic_id: str | None = None,
    verified_targets: list[str] | tuple[str, ...] | None = None,
    project: Any = None,
) -> dict[str, Any]:
    """Persist a redacted, deduplicated Attack Primitive and trigger chain matching."""
    clean_project_id = _require_ascii_id(project_id, "project_id")
    if kind not in PRIMITIVE_KINDS:
        raise InvalidInput(
            f"invalid primitive kind '{kind}'; expected one of {sorted(PRIMITIVE_KINDS)}"
        )
    clean_subtype = _normalize_subtype(subtype)
    clean_summary = redact_text((summary or "").strip())
    if not clean_summary:
        raise InvalidInput("primitive summary must be non-empty")
    clean_slot = _normalize_optional_ascii_id(
        account_slot, "account_slot", max_len=16, upper=True
    )
    clean_asset_id = _normalize_optional_ascii_id(asset_id, "asset_id", max_len=128)
    clean_source_fact_id = _normalize_optional_ascii_id(
        source_fact_id, "source_fact_id", max_len=128
    )
    clean_source_traffic_id = _normalize_optional_ascii_id(
        source_traffic_id, "source_traffic_id", max_len=32
    )
    if attributes is not None and not isinstance(attributes, dict):
        raise InvalidInput("attributes must be a JSON object")
    clean_attrs = redact_attributes(attributes or {})
    clean_verified = _dedup_preserve(verified_targets)

    fingerprint = _compute_fingerprint(
        kind=kind,
        subtype=clean_subtype,
        account_slot=clean_slot,
        asset_id=clean_asset_id,
        summary=clean_summary,
        attributes=clean_attrs,
    )

    _lock_project_row(conn, clean_project_id)

    now = utc_now()
    existing = (
        conn.execute(
            select(PRIMITIVES).where(
                PRIMITIVES.c.project_id == clean_project_id,
                PRIMITIVES.c.kind == kind,
                PRIMITIVES.c.subtype == clean_subtype,
                PRIMITIVES.c.fingerprint == fingerprint,
            )
        )
        .mappings()
        .one_or_none()
    )
    deduplicated = existing is not None
    if existing is not None:
        merged_verified = _dedup_preserve(
            [*_parse_json_list(existing.get("verified_targets_json")), *clean_verified]
        )
        updates: dict[str, Any] = {
            "verified_targets_json": merged_verified,
            "updated_at": now,
        }
        if existing.get("source_fact_id") is None and clean_source_fact_id is not None:
            updates["source_fact_id"] = clean_source_fact_id
        if existing.get("source_traffic_id") is None and clean_source_traffic_id is not None:
            updates["source_traffic_id"] = clean_source_traffic_id
        if existing.get("asset_id") is None and clean_asset_id is not None:
            updates["asset_id"] = clean_asset_id
        if existing.get("status") not in {"active", "invalidated"}:
            updates["status"] = "active"
        conn.execute(
            update(PRIMITIVES)
            .where(
                PRIMITIVES.c.project_id == clean_project_id,
                PRIMITIVES.c.id == existing["id"],
            )
            .values(**updates)
        )
        primitive_id = existing["id"]
    else:
        primitive_id = _next_primitive_id(conn, clean_project_id)
        conn.execute(
            insert(PRIMITIVES).values(
                id=primitive_id,
                project_id=clean_project_id,
                kind=kind,
                subtype=clean_subtype,
                account_slot=clean_slot,
                asset_id=clean_asset_id,
                source_fact_id=clean_source_fact_id,
                source_traffic_id=clean_source_traffic_id,
                fingerprint=fingerprint,
                summary=clean_summary,
                attributes_json=clean_attrs,
                verified_targets_json=clean_verified,
                status="active",
                created_at=now,
                updated_at=now,
            )
        )

    stored = (
        conn.execute(
            select(PRIMITIVES).where(
                PRIMITIVES.c.project_id == clean_project_id,
                PRIMITIVES.c.id == primitive_id,
            )
        )
        .mappings()
        .one()
    )
    primitive = _public_primitive(dict(stored))

    flags = _load_project_flags(conn, clean_project_id, project=project)
    matched: list[ChainOpportunity] = []
    if flags.get("chain_matcher", True):
        matched = match_chains_for_project(
            conn, clean_project_id, new_primitive=primitive
        )

    return {
        **primitive,
        "deduplicated": deduplicated,
        "chain_opportunities": [opp.to_dict() for opp in matched],
    }


def list_primitives(
    conn,
    project_id: str,
    *,
    kind: str | None = None,
    status: str | None = "active",
) -> list[dict[str, Any]]:
    """List project primitives ordered chronologically. Active primitives never cold-fold."""
    clean_project_id = _require_ascii_id(project_id, "project_id")
    if kind is not None and kind not in PRIMITIVE_KINDS:
        raise InvalidInput(
            f"invalid primitive kind '{kind}'; expected one of {sorted(PRIMITIVE_KINDS)}"
        )
    if status is not None and status not in PRIMITIVE_STATUSES:
        raise InvalidInput(
            f"invalid primitive status '{status}'; expected one of {sorted(PRIMITIVE_STATUSES)}"
        )
    stmt = (
        select(PRIMITIVES)
        .where(PRIMITIVES.c.project_id == clean_project_id)
        .order_by(PRIMITIVES.c.pk_id)
    )
    if kind is not None:
        stmt = stmt.where(PRIMITIVES.c.kind == kind)
    if status is not None:
        stmt = stmt.where(PRIMITIVES.c.status == status)
    return [_public_primitive(dict(row)) for row in conn.execute(stmt).mappings()]


def mark_verified_target(
    conn,
    project_id: str,
    primitive_id: str,
    target_asset_id: str,
) -> dict[str, Any]:
    """Record that a primitive has already been verified against a target asset/identifier."""
    clean_project_id = _require_ascii_id(project_id, "project_id")
    clean_primitive_id = _require_ascii_id(primitive_id, "primitive_id")
    clean_target = (target_asset_id or "").strip()
    if not clean_target:
        raise InvalidInput("target_asset_id must be non-empty")

    _lock_project_row(conn, clean_project_id)

    row = (
        conn.execute(
            select(PRIMITIVES).where(
                PRIMITIVES.c.project_id == clean_project_id,
                PRIMITIVES.c.id == clean_primitive_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise ResourceMissing(f"Primitive '{clean_primitive_id}' does not exist in this project")
    merged = _dedup_preserve(
        [*_parse_json_list(row.get("verified_targets_json")), clean_target]
    )
    now = utc_now()
    conn.execute(
        update(PRIMITIVES)
        .where(
            PRIMITIVES.c.project_id == clean_project_id,
            PRIMITIVES.c.id == clean_primitive_id,
        )
        .values(verified_targets_json=merged, updated_at=now)
    )
    updated = (
        conn.execute(
            select(PRIMITIVES).where(
                PRIMITIVES.c.project_id == clean_project_id,
                PRIMITIVES.c.id == clean_primitive_id,
            )
        )
        .mappings()
        .one()
    )
    return _public_primitive(dict(updated))


def update_primitive(
    conn,
    project_id: str,
    primitive_id: str,
    *,
    status: str | None = None,
    summary: str | None = None,
    verified_targets: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Update a primitive's lifecycle status, summary, or verified targets.

    Retiring a primitive to ``superseded`` or ``invalidated`` immediately stops
    ``heat_projection()`` from pinning its ancestor DAG hot.
    """
    clean_project_id = _require_ascii_id(project_id, "project_id")
    clean_primitive_id = _require_ascii_id(primitive_id, "primitive_id")
    if status is not None and status not in PRIMITIVE_STATUSES:
        raise InvalidInput(
            f"invalid primitive status '{status}'; expected one of {sorted(PRIMITIVE_STATUSES)}"
        )
    clean_summary: str | None = None
    if summary is not None:
        clean_summary = redact_text(summary.strip())
        if not clean_summary:
            raise InvalidInput("primitive summary must be non-empty")
    clean_targets = _dedup_preserve(list(verified_targets))
    if status is None and clean_summary is None and not clean_targets:
        raise InvalidInput(
            "update_primitive requires at least one of status, summary, or verified_targets"
        )

    _lock_project_row(conn, clean_project_id)

    row = (
        conn.execute(
            select(PRIMITIVES).where(
                PRIMITIVES.c.project_id == clean_project_id,
                PRIMITIVES.c.id == clean_primitive_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise ResourceMissing(
            f"Primitive '{clean_primitive_id}' does not exist in this project"
        )

    updated_prim: dict[str, Any] | None = None
    for target in clean_targets:
        updated_prim = mark_verified_target(
            conn, clean_project_id, clean_primitive_id, target
        )

    changes: dict[str, Any] = {}
    if status is not None:
        changes["status"] = status
    if clean_summary is not None:
        changes["summary"] = clean_summary
    if changes:
        changes["updated_at"] = utc_now()
        conn.execute(
            update(PRIMITIVES)
            .where(
                PRIMITIVES.c.project_id == clean_project_id,
                PRIMITIVES.c.id == clean_primitive_id,
            )
            .values(**changes)
        )
        stored = (
            conn.execute(
                select(PRIMITIVES).where(
                    PRIMITIVES.c.project_id == clean_project_id,
                    PRIMITIVES.c.id == clean_primitive_id,
                )
            )
            .mappings()
            .one()
        )
        return _public_primitive(dict(stored))

    assert updated_prim is not None
    return updated_prim


# ---------------------------------------------------------------------------
# Reactive Chain Matcher
# ---------------------------------------------------------------------------


def _is_internal_host(host: str | None) -> bool:
    if not host:
        return False
    cleaned = host.strip().lower().strip("[]").rstrip(".")
    if not cleaned:
        return False
    if cleaned in _INTERNAL_HOSTNAMES:
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        pass
    if any(cleaned.endswith(suffix) for suffix in _INTERNAL_SUFFIXES):
        return True
    # Single-label service hostnames (e.g. "redis", "internal-api", "metadata")
    # are non-public internal DNS names.
    if "." not in cleaned and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", cleaned):
        return True
    return False


def _parse_host_port(value: str) -> tuple[str | None, int | None]:
    raw = (value or "").strip()
    if not raw:
        return None, None
    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.hostname:
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme.lower() == "https" else 80 if parsed.scheme.lower() == "http" else None
            return parsed.hostname.lower(), port
    match = _HOST_PORT_TEXT_RE.search(raw)
    if match:
        host = match.group(1).strip("[]").lower()
        port = int(match.group(2))
        if 1 <= port <= 65535:
            return host, port
    # Bare hostname or IP without port
    candidate = raw.split("/", 1)[0].strip("[]").lower()
    if candidate and " " not in candidate:
        return candidate, None
    return None, None


def _is_admin_endpoint(
    text: str,
    *,
    attributes: dict[str, Any] | None = None,
    subtype: str | None = None,
) -> bool:
    attrs = attributes or {}
    if attrs.get("admin") is True or attrs.get("is_admin") is True or attrs.get("backend") is True:
        return True
    if str(attrs.get("endpoint_kind") or "").lower() in {
        "admin",
        "backend",
        "management",
        "console",
        "actuator",
    }:
        return True
    if subtype and any(
        tok in subtype.lower()
        for tok in ("admin", "manage", "console", "actuator", "internal_backend", "backoffice")
    ):
        return True
    if not text:
        return False
    parsed = urlsplit(text) if "://" in text else None
    host = (parsed.hostname or "").lower() if parsed else ""
    path = parsed.path if parsed else text
    if any(host.startswith(prefix) for prefix in _ADMIN_HOST_PREFIXES):
        return True
    return bool(_ADMIN_PATH_RE.search(path))


def _ascii_key_segment(part: str) -> str:
    if _is_printable_ascii(part):
        return part
    safe = re.sub(r"[^A-Za-z0-9_.:/@-]+", "_", part).strip("_")[:64]
    digest = hashlib.sha256(part.encode("utf-8")).hexdigest()[:12]
    return f"{safe}~{digest}" if safe else f"u~{digest}"


def _make_opportunity_key(rule: str, *parts: str) -> str:
    safe_rule = _ascii_key_segment(rule)
    safe_parts = [_ascii_key_segment(part) for part in parts if part]
    joined = ":".join(safe_parts)
    raw = f"{safe_rule}:{joined}"
    if len(raw) <= 200:
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"{safe_rule}:{joined[:170]}:{digest}"


def _load_project_assets(conn, project_id: str) -> list[dict[str, Any]]:
    try:
        rows = (
            conn.execute(
                select(
                    ASSETS.c.id,
                    ASSETS.c.kind,
                    ASSETS.c.label,
                    ASSETS.c.identity_json,
                    PROJECT_ASSETS.c.role,
                    PROJECT_ASSETS.c.scope_status,
                )
                .join(PROJECT_ASSETS, PROJECT_ASSETS.c.asset_id == ASSETS.c.id)
                .where(PROJECT_ASSETS.c.project_id == project_id)
                .order_by(PROJECT_ASSETS.c.pk_id)
            )
            .mappings()
            .all()
        )
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        return []
    return [
        {
            "id": r["id"],
            "kind": r["kind"],
            "label": r["label"],
            "identity": _parse_json_dict(r.get("identity_json")),
            "role": r.get("role"),
            "scope_status": r.get("scope_status"),
        }
        for r in rows
    ]


def _load_asset_fact_ids(conn, project_id: str) -> dict[str, list[str]]:
    try:
        rows = conn.execute(
            select(FACT_ASSETS.c.asset_id, FACT_ASSETS.c.fact_id)
            .where(FACT_ASSETS.c.project_id == project_id)
            .order_by(FACT_ASSETS.c.pk_id)
        ).all()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        return {}
    mapping: dict[str, list[str]] = {}
    for asset_id, fact_id in rows:
        mapping.setdefault(asset_id, [])
        if fact_id not in mapping[asset_id]:
            mapping[asset_id].append(fact_id)
    return mapping


def _load_published_identities(conn, project_id: str) -> dict[str, list[str]]:
    try:
        rows = conn.execute(
            select(DAST_IDENTITIES.c.account, DAST_IDENTITIES.c.site)
            .where(DAST_IDENTITIES.c.project_id == project_id)
            .order_by(DAST_IDENTITIES.c.pk_id)
        ).all()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        return {}
    by_account: dict[str, list[str]] = {}
    for account, site in rows:
        slot = str(account).strip().upper()
        if not slot:
            continue
        by_account.setdefault(slot, [])
        if site and site not in by_account[slot]:
            by_account[slot].append(site)
    return by_account


def _normalize_asset_input(asset: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(asset, dict):
        return None
    asset_id = asset.get("id") or asset.get("asset_id")
    label = str(asset.get("label") or asset.get("url") or asset.get("target") or "")
    identity = asset.get("identity") or asset.get("identity_json") or {}
    if not isinstance(identity, dict):
        identity = {}
    if not identity and asset.get("host"):
        identity = {
            "host": asset["host"],
            **({"port": asset["port"]} if asset.get("port") is not None else {}),
            **({"path": asset["path"]} if asset.get("path") else {}),
        }
    return {
        "id": asset_id,
        "kind": asset.get("kind") or "endpoint",
        "label": label,
        "identity": identity,
        "source_fact_id": asset.get("source_fact_id"),
        "attributes": asset.get("attributes") if isinstance(asset.get("attributes"), dict) else {},
    }


def _extract_internal_targets_from_primitive(prim: dict[str, Any]) -> list[dict[str, Any]]:
    if prim["kind"] not in {"domain_object_pool", "environment_constraint"}:
        return []
    attrs = prim.get("attributes") or {}
    candidates: list[tuple[str, int | None]] = []

    explicit_host = attrs.get("host") or attrs.get("internal_host")
    explicit_port = attrs.get("port")
    if isinstance(explicit_host, str) and explicit_host.strip():
        h, parsed_port = _parse_host_port(explicit_host)
        p = int(explicit_port) if isinstance(explicit_port, int) else parsed_port
        if h:
            candidates.append((h, p))

    for key in ("host_port", "address", "target", "url", "endpoint", "service"):
        val = attrs.get(key)
        if isinstance(val, str) and val.strip():
            h, p = _parse_host_port(val)
            if h:
                candidates.append((h, p))

    for list_key in ("hosts", "targets", "endpoints", "services", "internal_hosts"):
        vals = attrs.get(list_key)
        if isinstance(vals, list):
            for entry in vals:
                if isinstance(entry, str) and entry.strip():
                    h, p = _parse_host_port(entry)
                    if h:
                        candidates.append((h, p))

    if prim["subtype"].lower() in _INTERNAL_POOL_SUBTYPES or attrs.get("internal") is True:
        for match in _HOST_PORT_TEXT_RE.finditer(prim.get("summary") or ""):
            host = match.group(1).strip("[]").lower()
            port = int(match.group(2))
            if 1 <= port <= 65535:
                candidates.append((host, port))

    force_internal = attrs.get("internal") is True or str(attrs.get("visibility") or "").lower() == "internal"
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    for host, port in candidates:
        if not (force_internal or _is_internal_host(host)):
            continue
        target_label = f"{host}:{port}" if port is not None else host
        if target_label in seen:
            continue
        seen.add(target_label)
        results.append(
            {
                "key": target_label,
                "label": target_label,
                "primitive_id": prim["id"],
                "asset_id": prim.get("asset_id"),
                "source_fact_id": prim.get("source_fact_id"),
            }
        )
    return results


def _extract_internal_target_from_asset(
    asset: dict[str, Any], asset_facts: dict[str, list[str]]
) -> dict[str, Any] | None:
    identity = asset.get("identity") or {}
    host = identity.get("host")
    port = identity.get("port")
    if not host and asset.get("label"):
        host, parsed_port = _parse_host_port(asset["label"])
        if port is None:
            port = parsed_port
    if not isinstance(host, str) or not _is_internal_host(host):
        return None
    target_label = f"{host.lower()}:{port}" if port is not None else host.lower()
    fact_ids = list(asset_facts.get(asset["id"], [])) if asset.get("id") else []
    if asset.get("source_fact_id") and asset["source_fact_id"] not in fact_ids:
        fact_ids.insert(0, asset["source_fact_id"])
    return {
        "key": asset.get("id") or target_label,
        "label": target_label,
        "primitive_id": None,
        "asset_id": asset.get("id"),
        "source_fact_id": fact_ids[0] if fact_ids else None,
        "extra_fact_ids": fact_ids,
    }


def _emit_planning_event(conn, project_id: str, opportunity_key: str) -> bool:
    """Persist a high-priority chain_opportunity wake event once per opportunity_key."""
    already = conn.execute(
        select(PLANNING_EVENTS.c.pk_id)
        .where(
            PLANNING_EVENTS.c.project_id == project_id,
            PLANNING_EVENTS.c.source_kind == "chain_opportunity",
            PLANNING_EVENTS.c.source_id == opportunity_key,
        )
        .limit(1)
    ).first()
    if already is not None:
        return False

    now = utc_now()
    revision: int | None = None
    try:
        current_rev = conn.execute(
            select(PROJECTS.c.frontier_revision)
            .where(PROJECTS.c.project_id == project_id)
            .with_for_update()
        ).scalar_one_or_none()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        current_rev = None

    if current_rev is not None:
        revision = int(current_rev) + 1
        conn.execute(
            update(PROJECTS)
            .where(PROJECTS.c.project_id == project_id)
            .values(frontier_revision=revision)
        )
        # Pull deferred Decide scheduling forward when a chain opportunity fires.
        next_at = conn.execute(
            select(PROJECTS.c.next_reason_at).where(PROJECTS.c.project_id == project_id)
        ).scalar_one_or_none()
        if next_at is not None and next_at > now:
            conn.execute(
                update(PROJECTS)
                .where(PROJECTS.c.project_id == project_id)
                .values(next_reason_at=now)
            )
    else:
        max_rev = conn.execute(
            select(func.max(PLANNING_EVENTS.c.frontier_revision)).where(
                PLANNING_EVENTS.c.project_id == project_id
            )
        ).scalar_one_or_none()
        revision = int(max_rev or 0) + 1

    conn.execute(
        insert(PLANNING_EVENTS).values(
            project_id=project_id,
            frontier_revision=revision,
            source_kind="chain_opportunity",
            source_id=opportunity_key,
            created_at=now,
        )
    )
    return True


def _is_ssrf_gadget(prim: dict[str, Any]) -> bool:
    if prim["kind"] != "capability_gadget":
        return False
    sub = prim["subtype"].lower()
    return "ssrf" in sub or sub in {"url_fetch", "server_side_request", "http_proxy_sink"}


def _gadget_family(prim: dict[str, Any]) -> str | None:
    if prim["kind"] != "capability_gadget":
        return None
    sub = prim["subtype"].lower()
    if sub in _UPLOAD_GADGET_SUBTYPES or "upload" in sub or "file_write" in sub:
        return "upload"
    if sub in _READ_GADGET_SUBTYPES or "file_read" in sub or "traversal" in sub or sub == "lfi":
        return "read"
    return None


def _matches_gadget_target_primitive(family: str, candidate: dict[str, Any]) -> bool:
    keywords = _UPLOAD_TARGET_KEYWORDS if family == "upload" else _READ_TARGET_KEYWORDS
    blob = " ".join(
        [
            candidate.get("subtype") or "",
            candidate.get("summary") or "",
            _canonical_json(candidate.get("attributes") or {}),
        ]
    ).lower()
    return any(kw in blob for kw in keywords)


def _matches_gadget_target_asset(family: str, asset: dict[str, Any]) -> bool:
    identity = asset.get("identity") or {}
    text = " ".join(
        str(part)
        for part in (
            asset.get("label") or "",
            identity.get("path") or "",
            identity.get("url") or "",
        )
        if part
    )
    pattern = _UPLOAD_EXEC_PATH_RE if family == "upload" else _FILE_READ_CONFIG_PATH_RE
    return bool(pattern.search(text))


def match_chains_for_project(
    conn,
    project_id: str,
    *,
    new_primitive: dict[str, Any] | None = None,
    new_asset: dict[str, Any] | None = None,
) -> list[ChainOpportunity]:
    """Run deterministic cross-stage attack chain matching rules for a project.

    When a chain opportunity matches, writes a deduplicated high-priority
    planning event (``source_kind="chain_opportunity"``, ``source_id=opportunity_key``)
    into ``investigation_planning_events``, increments
    ``investigation_projects.frontier_revision``, and returns the matched
    ``ChainOpportunity`` records (including both endpoint ``source_fact_id``s).
    """
    primitives = list_primitives(conn, project_id, status="active")
    assets = _load_project_assets(conn, project_id)
    normalized_new_asset = _normalize_asset_input(new_asset)
    if normalized_new_asset is not None:
        existing_asset_ids = {a["id"] for a in assets if a.get("id")}
        if not normalized_new_asset.get("id") or normalized_new_asset["id"] not in existing_asset_ids:
            assets.append(normalized_new_asset)

    asset_facts = _load_asset_fact_ids(conn, project_id)
    published_identities = _load_published_identities(conn, project_id)

    raw_opportunities: list[ChainOpportunity] = []
    seen_keys: set[str] = set()

    def _add(opp: ChainOpportunity) -> None:
        if opp.opportunity_key in seen_keys:
            return
        seen_keys.add(opp.opportunity_key)
        raw_opportunities.append(opp)

    # ------------------------------------------------------------------
    # Rule 1: Internal/non-public host:port × active ssrf_sink
    # ------------------------------------------------------------------
    ssrf_gadgets = [p for p in primitives if _is_ssrf_gadget(p)]
    if ssrf_gadgets:
        internal_targets: list[dict[str, Any]] = []
        for prim in primitives:
            internal_targets.extend(_extract_internal_targets_from_primitive(prim))
        for asset in assets:
            target = _extract_internal_target_from_asset(asset, asset_facts)
            if target is not None:
                internal_targets.append(target)

        for ssrf in ssrf_gadgets:
            verified = set(ssrf.get("verified_targets") or [])
            for target in internal_targets:
                if target.get("primitive_id") == ssrf["id"]:
                    continue
                if target["label"] in verified or (
                    target.get("asset_id") and target["asset_id"] in verified
                ):
                    continue
                fact_ids = tuple(
                    _dedup_preserve(
                        [
                            *(
                                [ssrf["source_fact_id"]]
                                if ssrf.get("source_fact_id")
                                else []
                            ),
                            *(
                                [target["source_fact_id"]]
                                if target.get("source_fact_id")
                                else []
                            ),
                            *(target.get("extra_fact_ids") or []),
                        ]
                    )
                )
                prim_ids = tuple(
                    _dedup_preserve(
                        [
                            ssrf["id"],
                            *(
                                [target["primitive_id"]]
                                if target.get("primitive_id")
                                else []
                            ),
                        ]
                    )
                )
                asset_ids = tuple(
                    _dedup_preserve(
                        [
                            *(
                                [ssrf["asset_id"]]
                                if ssrf.get("asset_id")
                                else []
                            ),
                            *(
                                [target["asset_id"]]
                                if target.get("asset_id")
                                else []
                            ),
                        ]
                    )
                )
                key = _make_opportunity_key(
                    "ssrf_to_internal_service", ssrf["id"], target["key"]
                )
                _add(
                    ChainOpportunity(
                        opportunity_key=key,
                        rule="ssrf_to_internal_service",
                        title=f"SSRF {ssrf['id']} -> internal service {target['label']}",
                        summary=(
                            f"Active SSRF gadget {ssrf['id']} ({ssrf['summary'][:120]}) "
                            f"can be chained against internal target {target['label']}."
                        ),
                        primitive_ids=prim_ids,
                        asset_ids=asset_ids,
                        source_fact_ids=fact_ids,
                        recommended_action=(
                            f"Use SSRF primitive {ssrf['id']} to probe internal service "
                            f"{target['label']} and verify reachability/response content."
                        ),
                        priority=10,
                    )
                )

    # ------------------------------------------------------------------
    # Rule 2: Admin/authenticated backend endpoint × active credential_or_secret
    # ------------------------------------------------------------------
    credentials = [p for p in primitives if p["kind"] == "credential_or_secret"]
    if credentials:
        admin_endpoints: list[dict[str, Any]] = []
        for asset in assets:
            label = asset.get("label") or ""
            identity = asset.get("identity") or {}
            path_or_url = str(identity.get("url") or identity.get("path") or label)
            if _is_admin_endpoint(
                label, attributes=asset.get("attributes")
            ) or _is_admin_endpoint(path_or_url, attributes=asset.get("attributes")):
                fact_ids = list(asset_facts.get(asset["id"], [])) if asset.get("id") else []
                if asset.get("source_fact_id") and asset["source_fact_id"] not in fact_ids:
                    fact_ids.insert(0, asset["source_fact_id"])
                admin_endpoints.append(
                    {
                        "key": asset.get("id") or label,
                        "label": label or path_or_url,
                        "asset_id": asset.get("id"),
                        "primitive_id": None,
                        "source_fact_ids": fact_ids,
                    }
                )
        for prim in primitives:
            if prim["kind"] not in {"domain_object_pool", "environment_constraint"}:
                continue
            attrs = prim.get("attributes") or {}
            url_hint = str(
                attrs.get("url")
                or attrs.get("endpoint")
                or attrs.get("path")
                or prim.get("summary")
                or ""
            )
            if _is_admin_endpoint(url_hint, attributes=attrs, subtype=prim["subtype"]):
                admin_endpoints.append(
                    {
                        "key": prim.get("asset_id") or prim["id"],
                        "label": url_hint[:160] or prim["subtype"],
                        "asset_id": prim.get("asset_id"),
                        "primitive_id": prim["id"],
                        "source_fact_ids": [prim["source_fact_id"]]
                        if prim.get("source_fact_id")
                        else [],
                    }
                )

        for cred in credentials:
            verified = set(cred.get("verified_targets") or [])
            for ep in admin_endpoints:
                if (
                    ep["key"] in verified
                    or ep["label"] in verified
                    or (ep.get("asset_id") and ep["asset_id"] in verified)
                ):
                    continue
                fact_ids = tuple(
                    _dedup_preserve(
                        [
                            *(
                                [cred["source_fact_id"]]
                                if cred.get("source_fact_id")
                                else []
                            ),
                            *(ep.get("source_fact_ids") or []),
                        ]
                    )
                )
                prim_ids = tuple(
                    _dedup_preserve(
                        [
                            cred["id"],
                            *(
                                [ep["primitive_id"]]
                                if ep.get("primitive_id")
                                else []
                            ),
                        ]
                    )
                )
                asset_ids = tuple(
                    _dedup_preserve(
                        [
                            *(
                                [cred["asset_id"]]
                                if cred.get("asset_id")
                                else []
                            ),
                            *(
                                [ep["asset_id"]]
                                if ep.get("asset_id")
                                else []
                            ),
                        ]
                    )
                )
                key = _make_opportunity_key(
                    "credential_to_admin_entry", cred["id"], ep["key"]
                )
                _add(
                    ChainOpportunity(
                        opportunity_key=key,
                        rule="credential_to_admin_entry",
                        title=f"Credential {cred['id']} -> admin endpoint {ep['label'][:80]}",
                        summary=(
                            f"Active credential primitive {cred['id']} ({cred['subtype']}) "
                            f"has not yet been verified against admin/backend endpoint {ep['label']}."
                        ),
                        primitive_ids=prim_ids,
                        asset_ids=asset_ids,
                        source_fact_ids=fact_ids,
                        recommended_action=(
                            f"Test credential primitive {cred['id']} against {ep['label']} "
                            f"and mark verified once confirmed."
                        ),
                        priority=10,
                    )
                )

    # ------------------------------------------------------------------
    # Rule 3: Private domain_object_pool (Account A) × published Account B session
    # ------------------------------------------------------------------
    # Gather available cross-identity accounts from published DAST identities
    # and active credential primitives.
    available_sessions: dict[str, dict[str, Any]] = {}
    for slot, sites in published_identities.items():
        available_sessions[slot] = {
            "account_slot": slot,
            "sites": sites,
            "primitive_ids": [],
            "source_fact_ids": [],
        }
    for cred in credentials:
        slot = cred.get("account_slot")
        if not slot:
            continue
        entry = available_sessions.setdefault(
            slot,
            {
                "account_slot": slot,
                "sites": [],
                "primitive_ids": [],
                "source_fact_ids": [],
            },
        )
        entry["primitive_ids"].append(cred["id"])
        if cred.get("source_fact_id"):
            entry["source_fact_ids"].append(cred["source_fact_id"])

    for obj in primitives:
        if obj["kind"] != "domain_object_pool":
            continue
        owner_slot = obj.get("account_slot")
        if not owner_slot:
            continue
        attrs = obj.get("attributes") or {}
        if str(attrs.get("visibility") or "").lower() == "public":
            continue
        if obj["subtype"].lower() in _INTERNAL_POOL_SUBTYPES and not attrs.get("object_id") and not attrs.get("object_ids"):
            continue
        verified = set(obj.get("verified_targets") or [])
        target_ref = str(
            obj.get("asset_id")
            or attrs.get("endpoint")
            or attrs.get("url")
            or obj["id"]
        )
        for other_slot, session_info in sorted(available_sessions.items()):
            if other_slot == owner_slot:
                continue
            verified_markers = {
                target_ref,
                other_slot,
                f"account:{other_slot}",
                f"cross_identity:{other_slot}",
                f"cross_identity:{other_slot}:{target_ref}",
            }
            if obj.get("asset_id"):
                verified_markers.add(obj["asset_id"])
            if verified & verified_markers:
                continue
            fact_ids = tuple(
                _dedup_preserve(
                    [
                        *(
                            [obj["source_fact_id"]]
                            if obj.get("source_fact_id")
                            else []
                        ),
                        *(session_info.get("source_fact_ids") or []),
                        *(
                            asset_facts.get(obj["asset_id"], [])
                            if obj.get("asset_id")
                            else []
                        ),
                    ]
                )
            )
            prim_ids = tuple(
                _dedup_preserve([obj["id"], *(session_info.get("primitive_ids") or [])])
            )
            asset_ids = tuple([obj["asset_id"]] if obj.get("asset_id") else [])
            key = _make_opportunity_key(
                "object_pool_cross_identity_idor",
                obj["id"],
                f"account_{other_slot}",
                target_ref,
            )
            _add(
                ChainOpportunity(
                    opportunity_key=key,
                    rule="object_pool_cross_identity_idor",
                    title=(
                        f"Cross-identity IDOR: Account {owner_slot} object {obj['id']} "
                        f"via Account {other_slot}"
                    ),
                    summary=(
                        f"Private object pool {obj['id']} owned by Account {owner_slot} "
                        f"({obj['summary'][:120]}) can be replayed with published Account "
                        f"{other_slot} session on {target_ref}."
                    ),
                    primitive_ids=prim_ids,
                    asset_ids=asset_ids,
                    source_fact_ids=fact_ids,
                    recommended_action=(
                        f"Replay Account {owner_slot} object identifier(s) from {obj['id']} "
                        f"using Account {other_slot} on {target_ref} to test horizontal/vertical IDOR."
                    ),
                    priority=9,
                )
            )

    # ------------------------------------------------------------------
    # Rule 4: file_upload_path / arbitrary_file_read × matching exec/config endpoint
    # ------------------------------------------------------------------
    file_gadgets = [(p, fam) for p in primitives if (fam := _gadget_family(p)) is not None]
    for gadget, family in file_gadgets:
        verified = set(gadget.get("verified_targets") or [])
        # Match against other primitives (e.g., LFI/include/webroot/config path)
        for other in primitives:
            if other["id"] == gadget["id"]:
                continue
            if not _matches_gadget_target_primitive(family, other):
                continue
            if other["id"] in verified or (
                other.get("asset_id") and other["asset_id"] in verified
            ):
                continue
            fact_ids = tuple(
                _dedup_preserve(
                    [
                        *(
                            [gadget["source_fact_id"]]
                            if gadget.get("source_fact_id")
                            else []
                        ),
                        *(
                            [other["source_fact_id"]]
                            if other.get("source_fact_id")
                            else []
                        ),
                    ]
                )
            )
            asset_ids = tuple(
                _dedup_preserve(
                    [
                        *(
                            [gadget["asset_id"]]
                            if gadget.get("asset_id")
                            else []
                        ),
                        *(
                            [other["asset_id"]]
                            if other.get("asset_id")
                            else []
                        ),
                    ]
                )
            )
            key = _make_opportunity_key("gadget_chain", gadget["id"], other["id"])
            _add(
                ChainOpportunity(
                    opportunity_key=key,
                    rule="gadget_chain",
                    title=f"Gadget chain: {gadget['id']} ({gadget['subtype']}) × {other['id']} ({other['subtype']})",
                    summary=(
                        f"File gadget {gadget['id']} ({gadget['subtype']}) pairs with "
                        f"primitive {other['id']} ({other['subtype']}: {other['summary'][:100]})."
                    ),
                    primitive_ids=(gadget["id"], other["id"]),
                    asset_ids=asset_ids,
                    source_fact_ids=fact_ids,
                    recommended_action=(
                        f"Chain {gadget['id']} ({gadget['subtype']}) with {other['id']} "
                        f"({other['subtype']}) to escalate to code execution or secret extraction."
                    ),
                    priority=9,
                )
            )

        # Match against project assets & new_asset
        for asset in assets:
            if not _matches_gadget_target_asset(family, asset):
                continue
            target_key = asset.get("id") or asset.get("label") or ""
            if not target_key:
                continue
            if target_key in verified or (
                asset.get("label") and asset["label"] in verified
            ):
                continue
            fact_ids = tuple(
                _dedup_preserve(
                    [
                        *(
                            [gadget["source_fact_id"]]
                            if gadget.get("source_fact_id")
                            else []
                        ),
                        *(
                            [asset["source_fact_id"]]
                            if asset.get("source_fact_id")
                            else []
                        ),
                        *(
                            asset_facts.get(asset["id"], [])
                            if asset.get("id")
                            else []
                        ),
                    ]
                )
            )
            asset_ids = tuple(
                _dedup_preserve(
                    [
                        *(
                            [gadget["asset_id"]]
                            if gadget.get("asset_id")
                            else []
                        ),
                        *(
                            [asset["id"]]
                            if asset.get("id")
                            else []
                        ),
                    ]
                )
            )
            key = _make_opportunity_key("gadget_chain", gadget["id"], target_key)
            _add(
                ChainOpportunity(
                    opportunity_key=key,
                    rule="gadget_chain",
                    title=f"Gadget chain: {gadget['id']} ({gadget['subtype']}) -> {asset['label'][:80]}",
                    summary=(
                        f"File gadget {gadget['id']} ({gadget['subtype']}) matches "
                        f"execution/config endpoint {asset['label']}."
                    ),
                    primitive_ids=(gadget["id"],),
                    asset_ids=asset_ids,
                    source_fact_ids=fact_ids,
                    recommended_action=(
                        f"Exploit {gadget['id']} ({gadget['subtype']}) against "
                        f"{asset['label']} to validate execution or configuration disclosure."
                    ),
                    priority=9,
                )
            )

    # Scope filtering when invoked reactively for a specific new primitive or asset.
    filtered: list[ChainOpportunity] = []
    new_prim_id = new_primitive.get("id") if isinstance(new_primitive, dict) else None
    new_asset_id = normalized_new_asset.get("id") if normalized_new_asset else None
    new_asset_label = normalized_new_asset.get("label") if normalized_new_asset else None
    for opp in raw_opportunities:
        if new_prim_id is not None and new_prim_id not in opp.primitive_ids:
            continue
        if normalized_new_asset is not None:
            matches_asset = (
                (new_asset_id and new_asset_id in opp.asset_ids)
                or (new_asset_label and new_asset_label in opp.summary)
                or (new_asset_id and new_asset_id in opp.opportunity_key)
            )
            if not matches_asset:
                continue
        emitted = _emit_planning_event(conn, project_id, opp.opportunity_key)
        filtered.append(
            ChainOpportunity(
                opportunity_key=opp.opportunity_key,
                rule=opp.rule,
                title=opp.title,
                summary=opp.summary,
                primitive_ids=opp.primitive_ids,
                asset_ids=opp.asset_ids,
                source_fact_ids=opp.source_fact_ids,
                recommended_action=opp.recommended_action,
                priority=opp.priority,
                emitted=emitted,
            )
        )
    return filtered


# ---------------------------------------------------------------------------
# Live-tool specs & handlers
# ---------------------------------------------------------------------------


class RecordPrimitiveArguments(StrictModel):
    kind: Literal[
        "credential_or_secret",
        "capability_gadget",
        "domain_object_pool",
        "environment_constraint",
    ]
    subtype: str = Field(min_length=1, max_length=64)
    summary: str = Field(min_length=1, max_length=4000)
    attributes: dict[str, Any] = Field(default_factory=dict)
    account_slot: str | None = Field(default=None, min_length=1, max_length=16)
    asset_id: str | None = Field(default=None, min_length=1, max_length=128)
    source_fact_id: str | None = Field(default=None, min_length=1, max_length=128)
    source_traffic_id: str | None = Field(default=None, min_length=1, max_length=32)
    verified_targets: list[str] = Field(default_factory=list, max_length=32)


class ListPrimitivesArguments(StrictModel):
    kind: (
        Literal[
            "credential_or_secret",
            "capability_gadget",
            "domain_object_pool",
            "environment_constraint",
        ]
        | None
    ) = None
    status: Literal["active", "superseded", "invalidated"] | None = "active"


class UpdatePrimitiveArguments(StrictModel):
    primitive_id: str = Field(min_length=1, max_length=128)
    status: Literal["active", "superseded", "invalidated"] | None = None
    summary: str | None = Field(default=None, min_length=1, max_length=4000)
    verified_targets: list[str] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def require_change(self) -> UpdatePrimitiveArguments:
        if self.status is None and self.summary is None and not self.verified_targets:
            raise ValueError(
                "update_primitive requires at least one of status, summary, or verified_targets"
            )
        return self


PRIMITIVE_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "record_primitive",
        "description": (
            "Record a persistent Attack Primitive (credential_or_secret, capability_gadget, "
            "domain_object_pool, or environment_constraint) that stays hot across Steps "
            "and triggers cross-stage Reactive Chain Matching. Plaintext credentials, "
            "cookies, tokens, and Authorization headers are automatically redacted."
        ),
        "input_schema": RecordPrimitiveArguments.model_json_schema(),
    },
    {
        "name": "list_primitives",
        "description": (
            "List active Attack Primitives recorded for this project (never cold-folded), "
            "optionally filtered by kind or status."
        ),
        "input_schema": ListPrimitivesArguments.model_json_schema(),
    },
    {
        "name": "update_primitive",
        "description": (
            "Update an existing Attack Primitive: retire stale/refuted primitives by setting "
            "status='superseded' or 'invalidated' (releasing heat pinning on their ancestor "
            "DAG), revise summary, or append verified_targets already tested with this primitive."
        ),
        "input_schema": UpdatePrimitiveArguments.model_json_schema(),
    },
]


def handle_primitive_tool(
    conn,
    project_id: str,
    tool_name: str,
    arguments: dict[str, Any] | None,
    *,
    project: Any = None,
) -> dict[str, Any]:
    """Dispatch ``record_primitive``, ``list_primitives``, and ``update_primitive`` live-tool calls."""
    flags = _load_project_flags(conn, project_id, project=project)
    if not flags.get("primitive_graph", True):
        raise StateConflict("primitive_graph capability is disabled for this project")

    payload = arguments if isinstance(arguments, dict) else {}
    if tool_name == "record_primitive":
        try:
            args = RecordPrimitiveArguments.model_validate(payload)
        except ValidationError as exc:
            raise InvalidInput(f"invalid record_primitive arguments: {exc}") from exc
        result = record_primitive(
            conn,
            project_id,
            kind=args.kind,
            subtype=args.subtype,
            summary=args.summary,
            attributes=args.attributes,
            account_slot=args.account_slot,
            asset_id=args.asset_id,
            source_fact_id=args.source_fact_id,
            source_traffic_id=args.source_traffic_id,
            verified_targets=args.verified_targets,
            project=project,
        )
        chain_opportunities = result.pop("chain_opportunities", [])
        deduplicated = result.pop("deduplicated", False)
        return {
            "primitive": result,
            "deduplicated": deduplicated,
            "chain_opportunities": chain_opportunities,
        }

    if tool_name == "list_primitives":
        try:
            args = ListPrimitivesArguments.model_validate(payload)
        except ValidationError as exc:
            raise InvalidInput(f"invalid list_primitives arguments: {exc}") from exc
        items = list_primitives(conn, project_id, kind=args.kind, status=args.status)
        return {
            "primitives": items,
            "total": len(items),
        }

    if tool_name == "update_primitive":
        try:
            args = UpdatePrimitiveArguments.model_validate(payload)
        except ValidationError as exc:
            raise InvalidInput(f"invalid update_primitive arguments: {exc}") from exc
        updated = update_primitive(
            conn,
            project_id,
            args.primitive_id,
            status=args.status,
            summary=args.summary,
            verified_targets=args.verified_targets,
        )
        return {
            "primitive": updated,
            "updated": True,
        }

    raise InvalidInput(f"unknown primitive tool: {tool_name}")
