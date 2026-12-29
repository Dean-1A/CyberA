"""Gateway passive traffic ingestion pipeline (Phase 1 P1-C1).

Incrementally consumes recorded exchanges from ``<traffic_root>/<project_id>/index.sqlite``
starting after ``investigation_projects.passive_traffic_rowid`` using a read-only
SQLite connection (``PRAGMA query_only=ON``).

Responsibilities:
- Honors ``capability_flags`` (``passive_ingestion``, ``passive_ingestion_shadow``,
  ``passive_signals``) for safe shadow rollout and instant rollback.
- Enforces project scope (``assets.scope``) and intercept deny rules
  (``assets.intercept.blocked_hosts``): only ``in_scope`` non-blocked traffic enters
  the asset graph or signal table; out-of-scope traffic never expands scope.
- Extracts normalized ``(origin, method, url_template)`` endpoints, nested parameter
  trees with inferred ``param_type`` / ``format_hint`` / redacted ``sample_shape``,
  and multi-identity (``anon`` / ``A`` / ``B``) response matrices with JSON key-tree
  SHA-256 structural fingerprints and response-length ranges.
- Never persists raw/plaintext cookies, tokens, Authorization headers, or credentials.
- Advances ``investigation_projects.passive_traffic_rowid`` atomically inside the
  caller's database transaction.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from sqlalchemy import func, select, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.dialects.mysql import insert

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import (
    capability_flags,
    passive_signals,
    traffic,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import identity as asset_identity
from cyber_agent.scenarios.investigation.assets import intercept
from cyber_agent.scenarios.investigation.assets import scope as asset_scope
from cyber_agent.scenarios.investigation.assets import service as asset_service
from cyber_agent.scenarios.investigation.assets.models import (
    ObservationInput,
    ParameterInput,
)

LOG = logging.getLogger(__name__)

PROJECTS = t.investigation_projects
ASSETS = t.investigation_assets
PROJECT_ASSETS = t.investigation_project_assets
OBS = t.investigation_asset_observations
SIGNALS = t.investigation_passive_signals

PASSIVE_SOURCE_KIND = "passive_traffic"
PASSIVE_RUN_ID = "system:passive_traffic"
PASSIVE_INTENT_ID = "passive"
IDENTITY_MARKER_HEADER = "x-cyberagent-identity-injected"

MAX_BODY_PARSE_BYTES = 256 * 1024
MAX_PARAMS_PER_ENDPOINT = 64
MAX_JSON_DEPTH = 8
MAX_SAMPLE_TRAFFIC_IDS = 5

# Pure static asset extensions skipped during passive endpoint registration so
# browser page loads do not flood the asset graph with images/fonts/stylesheets.
_STATIC_ASSET_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".mp4",
    ".mp3",
    ".pdf",
    ".map",
)

_NUMERIC_SEG_RE = re.compile(r"^\d+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_SEG_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_LONG_SEG_RE = re.compile(r"^[A-Za-z0-9_-]{24,}$")
_METHOD_RE = re.compile(r"^[A-Za-z]{1,16}$")
_PARAM_NAME_SANITIZE_RE = re.compile(r"[^\w.\[\]-]+")

_JWT_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,128}@[^@\s]{1,255}\.[A-Za-z]{2,24}$")
_URL_PREFIXES = ("http://", "https://", "ftp://", "ws://", "wss://", "file://", "gopher://")
_FILEPATH_EXT_RE = re.compile(
    r"\.(?:pdf|png|jpe?g|gif|svg|webp|txt|csv|tsv|xml|json|ya?ml|sql|log|zip|"
    r"tar|gz|bz2|7z|rar|php|jsp|asp|aspx|html?|js|ts|py|rb|go|java|conf|cfg|"
    r"env|ini|bak|old|swp|key|pem|crt|p12|xlsx?|docx?|pptx?)$",
    re.IGNORECASE,
)
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:\\")
_PHP_SERIALIZED_RE = re.compile(r"^(?:O:\d+:\"|a:\d+:\{|s:\d+:\"|C:\d+:\")")
_SERIALIZED_B64_PREFIXES = ("rO0AB", "gASV", "gAN", "/wEP")

_SENSITIVE_NAME_RE = re.compile(
    r"(?:^|[._\[\]-])(pass(?:word|wd)?|pwd|secret|token|auth(?:orization)?|"
    r"cookie|session(?:id)?|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"cred(?:ential)?s?|jwt|bearer|csrf|xsrf|sign(?:ature)?)(?:$|[._\[\]-])",
    re.IGNORECASE,
)

# Auth, credential, and standard HTTP transport headers excluded from parameter extraction.
_EXCLUDED_PARAM_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-cyberagent-identity",
        "x-cyberagent-identity-injected",
        "host",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "content-length",
        "content-type",
        "content-encoding",
        "accept",
        "accept-encoding",
        "accept-language",
        "accept-charset",
        "user-agent",
        "cache-control",
        "pragma",
        "origin",
        "referer",
        "dnt",
        "upgrade-insecure-requests",
        "if-none-match",
        "if-modified-since",
        "range",
        "priority",
    }
)
_EXCLUDED_HEADER_PREFIXES = ("sec-fetch-", "sec-ch-ua", "sec-websocket-")

_MULTIPART_DISP_RE = re.compile(
    r"""Content-Disposition:\s*form-data;\s*name="([^"]+)"(?:;\s*filename="([^"]*)")?""",
    re.IGNORECASE,
)


def _template_path(path: str) -> str:
    if not path:
        return "/"
    segments = path.split("/")
    for i, segment in enumerate(segments):
        if not segment:
            continue
        if _NUMERIC_SEG_RE.match(segment):
            segments[i] = "{id}"
        elif _UUID_RE.match(segment):
            segments[i] = "{uuid}"
        elif _HEX_SEG_RE.match(segment):
            segments[i] = "{hex}"
        elif _LONG_SEG_RE.match(segment):
            segments[i] = "{token}"
    result = "/".join(segments)
    return result if result.startswith("/") else "/" + result


def _parse_headers(head: str) -> list[tuple[str, str]]:
    if not head:
        return []
    out: list[tuple[str, str]] = []
    for line in head.splitlines()[1:]:
        name, sep, value = line.partition(":")
        if not sep:
            continue
        key = name.strip()
        if key:
            out.append((key, value.strip()))
    return out


def _header_first(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return None


def extract_identity_slot(req_head: str) -> str:
    """Extract identity slot (``anon``, ``A``, ``B``) from ``X-CyberAgent-Identity-Injected``."""
    headers = _parse_headers(req_head)
    raw = _header_first(headers, IDENTITY_MARKER_HEADER)
    if not raw:
        return "anon"
    token = raw.strip().split()[0] if raw.strip() else ""
    upper = token.upper()
    if upper in {"A", "B"}:
        return upper
    if token.lower() == "anon":
        return "anon"
    return "anon"


def json_key_tree(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Build a value-free canonical structural skeleton of a JSON payload."""
    if max_depth <= 0:
        return "<depth>"
    if isinstance(value, dict):
        return {
            str(k): json_key_tree(value[k], max_depth=max_depth - 1)
            for k in sorted(value.keys(), key=str)
        }
    if isinstance(value, list):
        if not value:
            return ["<empty>"]
        sample = value[:5]
        if all(isinstance(item, dict) for item in sample):
            merged: dict[str, Any] = {}
            for item in sample:
                for k, v in item.items():
                    sk = str(k)
                    if sk not in merged:
                        merged[sk] = json_key_tree(v, max_depth=max_depth - 1)
            return [{k: merged[k] for k in sorted(merged.keys())}]
        return [json_key_tree(sample[0], max_depth=max_depth - 1)]
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    return "str"


def compute_json_key_tree_hash(raw_body: bytes | str | None, content_type: str = "") -> str | None:
    """Return SHA-256 hex digest of the JSON key-tree skeleton, or None if not JSON."""
    if not raw_body:
        return None
    if isinstance(raw_body, bytes):
        if traffic.is_binary(content_type, raw_body):
            return None
        text = raw_body[:MAX_BODY_PARSE_BYTES].decode("utf-8", errors="replace")
    else:
        text = raw_body[:MAX_BODY_PARSE_BYTES]
    stripped = text.lstrip()
    if not stripped.startswith(("{", "[")):
        return None
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return None
    tree = json_key_tree(parsed)
    canonical = json.dumps(tree, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sanitize_param_name(raw: str) -> str:
    cleaned = _PARAM_NAME_SANITIZE_RE.sub("_", (raw or "").strip()).strip("_")
    if not cleaned:
        cleaned = "param"
    return cleaned[:100]


def _infer_string_format_hint(value: str) -> str | None:
    stripped = value.strip()
    if not stripped:
        return None
    if _UUID_RE.match(stripped):
        return "uuid"
    if _JWT_RE.match(stripped):
        return "jwt"
    lowered = stripped.lower()
    if lowered.startswith(_URL_PREFIXES):
        return "url"
    if _EMAIL_RE.match(stripped):
        return "email"
    if stripped.startswith(_SERIALIZED_B64_PREFIXES) or _PHP_SERIALIZED_RE.match(stripped):
        return "serialized"
    if _NUMERIC_SEG_RE.match(stripped) and len(stripped) <= 18:
        return "int_id"
    if (
        stripped.startswith(("/", "./", "../", "~/", "\\"))
        or _WINDOWS_PATH_RE.match(stripped)
        or (
            ("/" in stripped or "\\" in stripped)
            and _FILEPATH_EXT_RE.search(stripped) is not None
        )
        or _FILEPATH_EXT_RE.search(stripped) is not None
    ):
        return "filepath"
    return None


def _infer_param_metadata(
    name_or_path: str, value: Any
) -> tuple[str, str | None, str]:
    """Return ``(param_type, format_hint, redacted_sample_shape)`` without leaking values."""
    sensitive = bool(_SENSITIVE_NAME_RE.search(name_or_path))
    if value is None:
        return "null", None, "<redacted>" if sensitive else "null"
    if isinstance(value, bool):
        return "boolean", None, "<redacted>" if sensitive else "bool"
    if isinstance(value, int):
        hint = "int_id" if value >= 0 else None
        shape = "<redacted>" if sensitive else f"int(digits={len(str(abs(value)))})"
        return "integer", hint, shape
    if isinstance(value, float):
        return "number", None, "<redacted>" if sensitive else "float"
    if isinstance(value, list):
        return "array", None, "<redacted>" if sensitive else f"array(len={len(value)})"
    if isinstance(value, dict):
        return "object", None, "<redacted>" if sensitive else f"object(keys={len(value)})"

    text = str(value)
    hint = _infer_string_format_hint(text)
    if hint == "int_id":
        param_type = "integer"
    elif text.lower() in {"true", "false"}:
        param_type = "boolean"
    else:
        param_type = "string"

    if sensitive:
        return param_type, hint, "<redacted>"
    if hint == "jwt":
        return "string", "jwt", "<redacted:jwt>"
    if hint == "uuid":
        return "string", "uuid", "uuid(36)"
    if hint == "email":
        return "string", "email", f"email(len={len(text)})"
    if hint == "url":
        scheme = urlsplit(text).scheme.lower() or "http"
        return "string", "url", f"url({scheme})"
    if hint == "filepath":
        ext_match = _FILEPATH_EXT_RE.search(text)
        ext = ext_match.group(0).lower() if ext_match else ""
        return "string", "filepath", f"filepath(ext={ext})" if ext else "filepath"
    if hint == "serialized":
        return "string", "serialized", f"serialized(len={len(text)})"
    if hint == "int_id":
        return "integer", "int_id", f"int(digits={len(text.strip())})"
    if not text:
        return "string", None, "str(empty)"
    return param_type, None, f"str(len={len(text)})"


def _make_param_entry(
    *,
    location: str,
    raw_path: str,
    param_type: str | None,
    format_hint: str | None,
    sample_shape: str | None,
) -> dict[str, Any]:
    path = (raw_path or "param").strip()[:256] or "param"
    name = _sanitize_param_name(path)
    model = ParameterInput(
        name=name,
        location=location,  # type: ignore[arg-type]
        path=path,
        param_type=param_type[:32] if param_type else None,
        format_hint=format_hint[:64] if format_hint else None,
        sample_shape=sample_shape[:128] if sample_shape else None,
    )
    return model.model_dump(exclude_none=True)


def _walk_json_params(
    node: Any,
    prefix: str,
    out: list[dict[str, Any]],
    *,
    depth: int = 0,
) -> None:
    if depth > MAX_JSON_DEPTH or len(out) >= MAX_PARAMS_PER_ENDPOINT:
        return
    if isinstance(node, dict):
        if not node and prefix:
            ptype, hint, shape = _infer_param_metadata(prefix, node)
            out.append(
                _make_param_entry(
                    location="body",
                    raw_path=prefix,
                    param_type=ptype,
                    format_hint=hint,
                    sample_shape=shape,
                )
            )
            return
        for key, value in node.items():
            if len(out) >= MAX_PARAMS_PER_ENDPOINT:
                break
            child = f"{prefix}.{key}" if prefix else str(key)
            _walk_json_params(value, child, out, depth=depth + 1)
    elif isinstance(node, list):
        if not node:
            if prefix:
                ptype, hint, shape = _infer_param_metadata(prefix, node)
                out.append(
                    _make_param_entry(
                        location="body",
                        raw_path=prefix,
                        param_type=ptype,
                        format_hint=hint,
                        sample_shape=shape,
                    )
                )
            return
        if any(isinstance(item, dict) for item in node[:3]):
            seen_child_paths: set[str] = set()
            for item in node[:3]:
                if isinstance(item, dict):
                    temp: list[dict[str, Any]] = []
                    _walk_json_params(
                        item,
                        f"{prefix}[]" if prefix else "[]",
                        temp,
                        depth=depth + 1,
                    )
                    for entry in temp:
                        p = entry.get("path") or entry["name"]
                        if p not in seen_child_paths and len(out) < MAX_PARAMS_PER_ENDPOINT:
                            seen_child_paths.add(p)
                            out.append(entry)
        else:
            if prefix:
                first_type, first_hint, _ = _infer_param_metadata(prefix, node[0])
                sensitive = bool(_SENSITIVE_NAME_RE.search(prefix))
                shape = (
                    "<redacted>"
                    if sensitive
                    else f"array[{len(node)}]({first_type})"
                )
                out.append(
                    _make_param_entry(
                        location="body",
                        raw_path=prefix,
                        param_type="array",
                        format_hint=first_hint,
                        sample_shape=shape,
                    )
                )
    else:
        if prefix:
            ptype, hint, shape = _infer_param_metadata(prefix, node)
            out.append(
                _make_param_entry(
                    location="body",
                    raw_path=prefix,
                    param_type=ptype,
                    format_hint=hint,
                    sample_shape=shape,
                )
            )


def extract_parameters(
    url: str,
    url_template: str,
    req_head: str,
    req_body: bytes | str | None,
) -> list[dict[str, Any]]:
    """Extract normalized, redacted parameter tree from path, query, body, and headers."""
    params: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(entry: dict[str, Any]) -> None:
        if len(params) >= MAX_PARAMS_PER_ENDPOINT:
            return
        key = (entry["location"], entry.get("path") or entry["name"])
        if key not in seen_keys:
            seen_keys.add(key)
            params.append(entry)

    parsed_url = urlsplit(url)
    # 1. Path template placeholders
    raw_segments = [seg for seg in (parsed_url.path or "/").split("/") if seg]
    tmpl_segments = [seg for seg in (url_template or "/").split("/") if seg]
    for idx, seg in enumerate(tmpl_segments):
        if seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
            placeholder = seg[1:-1]
            raw_val = raw_segments[idx] if idx < len(raw_segments) else ""
            if placeholder == "id":
                ptype, hint, shape = "integer", "int_id", f"int(digits={len(raw_val) or 1})"
            elif placeholder == "uuid":
                ptype, hint, shape = "string", "uuid", "uuid(36)"
            elif raw_val:
                ptype, hint, shape = _infer_param_metadata(placeholder, raw_val)
            else:
                ptype, hint, shape = "string", None, "str"
            _add(
                _make_param_entry(
                    location="path",
                    raw_path=placeholder,
                    param_type=ptype,
                    format_hint=hint,
                    sample_shape=shape,
                )
            )

    # 2. Query parameters
    for key, val in parse_qsl(parsed_url.query, keep_blank_values=True):
        if not key:
            continue
        ptype, hint, shape = _infer_param_metadata(key, val)
        _add(
            _make_param_entry(
                location="query",
                raw_path=key,
                param_type=ptype,
                format_hint=hint,
                sample_shape=shape,
            )
        )

    # 3. Request headers (strictly excluding auth/cookie/secret and standard transport headers)
    req_headers = _parse_headers(req_head)
    for hname, hval in req_headers:
        lowered = hname.lower()
        if (
            lowered in _EXCLUDED_PARAM_HEADERS
            or lowered.startswith(_EXCLUDED_HEADER_PREFIXES)
            or _SENSITIVE_NAME_RE.search(lowered)
        ):
            continue
        ptype, hint, shape = _infer_param_metadata(hname, hval)
        _add(
            _make_param_entry(
                location="header",
                raw_path=hname,
                param_type=ptype,
                format_hint=hint,
                sample_shape=shape,
            )
        )

    # 4. Request body (JSON nested tree, form-urlencoded, or multipart)
    if req_body:
        req_ct = (_header_first(req_headers, "content-type") or "").lower()
        if isinstance(req_body, bytes):
            is_bin = traffic.is_binary(req_ct, req_body)
            body_text = (
                ""
                if is_bin
                else req_body[:MAX_BODY_PARSE_BYTES].decode("utf-8", errors="replace")
            )
        else:
            body_text = req_body[:MAX_BODY_PARSE_BYTES]

        if body_text:
            stripped = body_text.lstrip()
            if "json" in req_ct or stripped.startswith(("{", "[")):
                try:
                    parsed_json = json.loads(stripped)
                except ValueError:
                    parsed_json = None
                if isinstance(parsed_json, (dict, list)):
                    json_params: list[dict[str, Any]] = []
                    _walk_json_params(parsed_json, "", json_params, depth=0)
                    for entry in json_params:
                        _add(entry)
            elif "application/x-www-form-urlencoded" in req_ct:
                for key, val in parse_qsl(body_text, keep_blank_values=True):
                    if not key:
                        continue
                    ptype, hint, shape = _infer_param_metadata(key, val)
                    _add(
                        _make_param_entry(
                            location="body",
                            raw_path=key,
                            param_type=ptype,
                            format_hint=hint,
                            sample_shape=shape,
                        )
                    )
            elif "multipart/form-data" in req_ct:
                for match in _MULTIPART_DISP_RE.finditer(body_text):
                    field_name, filename = match.group(1), match.group(2)
                    if not field_name:
                        continue
                    if filename is not None:
                        ext_match = _FILEPATH_EXT_RE.search(filename)
                        ext = ext_match.group(0).lower() if ext_match else ""
                        shape = f"filepath(ext={ext})" if ext else "filepath"
                        _add(
                            _make_param_entry(
                                location="body",
                                raw_path=field_name,
                                param_type="file",
                                format_hint="filepath",
                                sample_shape=shape,
                            )
                        )
                    else:
                        sensitive = bool(_SENSITIVE_NAME_RE.search(field_name))
                        _add(
                            _make_param_entry(
                                location="body",
                                raw_path=field_name,
                                param_type="string",
                                format_hint=None,
                                sample_shape="<redacted>" if sensitive else "str",
                            )
                        )

    return params


def _merge_parameters(
    existing: list[dict[str, Any]], incoming: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for item in (*existing, *incoming):
        if not isinstance(item, Mapping):
            continue
        loc = str(item.get("location") or "")
        path = str(item.get("path") or item.get("name") or "")
        if not loc or not path:
            continue
        key = (loc, path)
        if key not in merged:
            merged[key] = dict(item)
            order.append(key)
        else:
            prev = merged[key]
            # Upgrade missing type/hint/shape when newer traffic supplies richer info.
            for field in ("param_type", "format_hint", "sample_shape"):
                if not prev.get(field) and item.get(field):
                    prev[field] = item[field]
    return [merged[k] for k in order[:MAX_PARAMS_PER_ENDPOINT]]


def _update_slot_entry(
    matrix: dict[str, dict[str, Any]],
    slot: str,
    *,
    status: int,
    json_hash: str | None,
    resp_len: int,
    traffic_id: str,
) -> None:
    entry = matrix.get(slot)
    if entry is None:
        entry = {
            "statuses": [],
            "json_key_tree_hashes": [],
            "json_key_tree_hash": None,
            "min_len": resp_len,
            "max_len": resp_len,
            "sample_count": 0,
            "sample_traffic_ids": [],
        }
        matrix[slot] = entry
    if status and status not in entry["statuses"]:
        entry["statuses"] = sorted({*entry["statuses"], status})
    if json_hash:
        if json_hash not in entry["json_key_tree_hashes"]:
            entry["json_key_tree_hashes"] = sorted(
                {*entry["json_key_tree_hashes"], json_hash}
            )[-8:]
        entry["json_key_tree_hash"] = json_hash
    entry["min_len"] = min(int(entry["min_len"]), resp_len)
    entry["max_len"] = max(int(entry["max_len"]), resp_len)
    entry["sample_count"] = int(entry["sample_count"]) + 1
    if traffic_id and traffic_id not in entry["sample_traffic_ids"]:
        entry["sample_traffic_ids"] = (
            entry["sample_traffic_ids"] + [traffic_id]
        )[-MAX_SAMPLE_TRAFFIC_IDS:]


def _merge_identity_matrices(
    existing: Mapping[str, Any] | None, incoming: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    if isinstance(existing, Mapping):
        for slot, data in existing.items():
            if isinstance(data, Mapping):
                merged[str(slot)] = {
                    "statuses": sorted({int(s) for s in data.get("statuses") or []}),
                    "json_key_tree_hashes": list(data.get("json_key_tree_hashes") or []),
                    "json_key_tree_hash": data.get("json_key_tree_hash"),
                    "min_len": int(data.get("min_len") or 0),
                    "max_len": int(data.get("max_len") or 0),
                    "sample_count": int(data.get("sample_count") or 0),
                    "sample_traffic_ids": list(data.get("sample_traffic_ids") or [])[
                        -MAX_SAMPLE_TRAFFIC_IDS:
                    ],
                }
    for slot, data in incoming.items():
        slot_key = str(slot)
        if slot_key not in merged:
            merged[slot_key] = dict(data)
            continue
        prev = merged[slot_key]
        prev["statuses"] = sorted({*prev["statuses"], *data.get("statuses", [])})
        hashes = sorted(
            {
                *prev.get("json_key_tree_hashes", []),
                *data.get("json_key_tree_hashes", []),
            }
        )[-8:]
        prev["json_key_tree_hashes"] = hashes
        if data.get("json_key_tree_hash"):
            prev["json_key_tree_hash"] = data["json_key_tree_hash"]
        prev["min_len"] = min(prev["min_len"], int(data["min_len"]))
        prev["max_len"] = max(prev["max_len"], int(data["max_len"]))
        prev["sample_count"] = prev["sample_count"] + int(data["sample_count"])
        tids = list(dict.fromkeys([*prev["sample_traffic_ids"], *data["sample_traffic_ids"]]))
        prev["sample_traffic_ids"] = tids[-MAX_SAMPLE_TRAFFIC_IDS:]
    return merged


def _matrix_diff_reasons(matrix: Mapping[str, Any]) -> list[str]:
    if not isinstance(matrix, Mapping) or len(matrix) < 2:
        return []
    slots = list(matrix.values())
    reasons: list[str] = []
    status_sets = {tuple(sorted(s.get("statuses") or [])) for s in slots if isinstance(s, Mapping)}
    if len(status_sets) > 1:
        reasons.append("status_diff")
    schema_hashes = {
        s.get("json_key_tree_hash")
        for s in slots
        if isinstance(s, Mapping) and s.get("json_key_tree_hash")
    }
    if len(schema_hashes) > 1:
        reasons.append("schema_diff")
    ranges = [
        (int(s.get("min_len") or 0), int(s.get("max_len") or 0))
        for s in slots
        if isinstance(s, Mapping)
    ]
    if len(ranges) >= 2:
        for i in range(len(ranges)):
            for j in range(i + 1, len(ranges)):
                lo_a, hi_a = ranges[i]
                lo_b, hi_b = ranges[j]
                if hi_a < lo_b or hi_b < lo_a:
                    gap = max(lo_b - hi_a, lo_a - hi_b)
                    scale = max(hi_a, hi_b, 1)
                    if gap >= max(64, int(scale * 0.2)):
                        reasons.append("length_diff")
                        break
            if "length_diff" in reasons:
                break
    return reasons


def _load_blob_if_small(project_dir: Path, digest: str | None, inline: bytes) -> bytes:
    if not digest:
        return inline
    blob_path = project_dir / "blobs" / digest[:2] / digest
    try:
        if blob_path.is_file() and blob_path.stat().st_size <= MAX_BODY_PARSE_BYTES:
            return blob_path.read_bytes()
    except OSError:
        pass
    return inline


def _normalize_endpoint_url(url: str, raw_template: str | None) -> tuple[str, str, str, str, str] | None:
    """Return ``(host_kind, host, origin_url, normalized_path, target_url)`` or None."""
    if not url:
        return None
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        host_kind, host = asset_identity.host_name(parsed.hostname)
        port = (
            parsed.port
            if parsed.port is not None
            else (443 if scheme == "https" else 80)
        )
    except ValueError:
        return None
    if port < 1 or port > 65535:
        return None
    authority = f"[{host}]" if host_kind == "ip" else host
    default_port = 443 if scheme == "https" else 80
    origin_url = f"{scheme}://{authority}" + (f":{port}" if port != default_port else "")
    candidate_path = (raw_template or "").split("?", 1)[0].split("#", 1)[0].strip()
    if not candidate_path:
        candidate_path = _template_path(parsed.path or "/")
    if not candidate_path.startswith("/"):
        candidate_path = "/" + candidate_path
    if any(ord(c) < 32 or c.isspace() or c == "\\" for c in candidate_path):
        candidate_path = _template_path(parsed.path or "/")
        if any(ord(c) < 32 or c.isspace() or c == "\\" for c in candidate_path):
            return None
    target_url = f"{origin_url}{candidate_path}"
    return host_kind, host, origin_url, candidate_path, target_url


def _parse_json_mapping(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return None
        if isinstance(parsed, Mapping):
            return dict(parsed)
    return None


def _is_static_asset_path(path: str) -> bool:
    return (path or "").lower().endswith(_STATIC_ASSET_EXTENSIONS)


def _lock_project_row(conn, project_id: str) -> None:
    """Acquire the shared project row lock when the parent ``projects`` table exists."""
    if conn.dialect.name == "sqlite" and not sa_inspect(conn).has_table(t.projects.name):
        return
    try:
        repo.scope(conn, project_id, lock=True)
    except LookupError:
        return


def _fetch_sqlite_batch(
    index_path: Path, last_rowid: int, max_batch: int
) -> list[dict[str, Any]]:
    with closing(sqlite3.connect(index_path, timeout=5)) as conn:
        conn.execute("PRAGMA query_only=ON")
        rows = conn.execute(
            "SELECT e.rowid, e.id, e.ts, e.host, e.method, e.url_template, e.url, "
            "e.status, e.content_type, e.req_len, e.resp_len, "
            "b.req_head, b.req_body, b.req_blob, "
            "b.resp_head, b.resp_body, b.resp_blob "
            "FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id "
            "WHERE e.rowid > ? ORDER BY e.rowid ASC LIMIT ?",
            (last_rowid, max_batch),
        ).fetchall()
    columns = (
        "rowid",
        "id",
        "ts",
        "host",
        "method",
        "url_template",
        "url",
        "status",
        "content_type",
        "req_len",
        "resp_len",
        "req_head",
        "req_body",
        "req_blob",
        "resp_head",
        "resp_body",
        "resp_blob",
    )
    return [dict(zip(columns, row, strict=True)) for row in rows]


def read_pending_traffic(
    project_id: str,
    *,
    last_rowid: int = 0,
    traffic_root: Path | str | None = None,
    max_batch: int = 200,
) -> list[dict[str, Any]]:
    """Read pending traffic rows and small blobs from SQLite outside any DB transaction."""
    base_dir = Path(traffic_root) if traffic_root is not None else traffic.root()
    if base_dir is None:
        return []
    project_dir = base_dir / project_id
    index_path = project_dir / "index.sqlite"
    if not index_path.is_file():
        return []
    batch_limit = max(1, min(int(max_batch), 2000))
    rows = _fetch_sqlite_batch(index_path, int(last_rowid or 0), batch_limit)
    for row in rows:
        row["req_body"] = _load_blob_if_small(
            project_dir, row.get("req_blob"), bytes(row.get("req_body") or b"")
        )
        row["resp_body"] = _load_blob_if_small(
            project_dir, row.get("resp_blob"), bytes(row.get("resp_body") or b"")
        )
        row["req_blob"] = None
        row["resp_blob"] = None
    return rows


def _previous_passive_attrs(conn, project_id: str, asset_id: str) -> dict[str, Any]:
    row = conn.execute(
        select(OBS.c.attributes_json)
        .where(
            OBS.c.project_id == project_id,
            OBS.c.asset_id == asset_id,
            OBS.c.source_kind == PASSIVE_SOURCE_KIND,
        )
        .order_by(OBS.c.pk_id.desc())
        .limit(1)
    ).scalar_one_or_none()
    return _parse_json_mapping(row) or {}


def ingest_project_traffic(
    conn,
    project_id: str,
    *,
    traffic_root: Path | str | None = None,
    flags: Mapping[str, Any] | None = None,
    max_batch: int = 200,
    preloaded_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Incrementally ingest recorded gateway traffic for one project.

    Runs inside the caller's transaction so asset upserts, passive observations,
    passive signals, and ``passive_traffic_rowid`` advance atomically.
    Callers may pass ``preloaded_rows`` from :func:`read_pending_traffic` to keep
    SQLite and blob filesystem I/O outside the MySQL transaction.
    """
    _lock_project_row(conn, project_id)
    project_row = (
        conn.execute(
            select(
                PROJECTS.c.passive_traffic_rowid,
                PROJECTS.c.capability_flags_json,
                PROJECTS.c.asset_realm,
            )
            .where(PROJECTS.c.project_id == project_id)
            .with_for_update()
        )
        .mappings()
        .one_or_none()
    )
    if project_row is None:
        return {
            "project_id": project_id,
            "enabled": False,
            "shadow": False,
            "ingested": 0,
            "endpoints_upserted": 0,
            "signals_recorded": 0,
            "dropped_out_of_scope": 0,
            "skipped_static_assets": 0,
            "last_rowid": 0,
            "reason": "project_not_found",
        }

    resolved_flags = capability_flags.resolve(
        dict(flags)
        if flags is not None
        else _parse_json_mapping(project_row["capability_flags_json"])
    )
    start_rowid = int(project_row["passive_traffic_rowid"] or 0)
    if not resolved_flags.get("passive_ingestion", False):
        return {
            "project_id": project_id,
            "enabled": False,
            "shadow": False,
            "ingested": 0,
            "endpoints_upserted": 0,
            "signals_recorded": 0,
            "dropped_out_of_scope": 0,
            "skipped_static_assets": 0,
            "last_rowid": start_rowid,
        }

    shadow = bool(resolved_flags.get("passive_ingestion_shadow", False))
    signals_enabled = bool(resolved_flags.get("passive_signals", False))
    project_dir: Path | None = None

    if preloaded_rows is not None:
        rows = [row for row in preloaded_rows if int(row["rowid"]) > start_rowid]
    else:
        base_dir = Path(traffic_root) if traffic_root is not None else traffic.root()
        if base_dir is None:
            return {
                "project_id": project_id,
                "enabled": True,
                "shadow": shadow,
                "ingested": 0,
                "endpoints_upserted": 0,
                "signals_recorded": 0,
                "dropped_out_of_scope": 0,
                "skipped_static_assets": 0,
                "last_rowid": start_rowid,
                "reason": "traffic_dir_unconfigured",
            }

        project_dir = base_dir / project_id
        index_path = project_dir / "index.sqlite"
        if not index_path.is_file():
            return {
                "project_id": project_id,
                "enabled": True,
                "shadow": shadow,
                "ingested": 0,
                "endpoints_upserted": 0,
                "signals_recorded": 0,
                "dropped_out_of_scope": 0,
                "skipped_static_assets": 0,
                "last_rowid": start_rowid,
                "reason": "no_traffic_store",
            }

        rows = read_pending_traffic(
            project_id,
            last_rowid=start_rowid,
            traffic_root=base_dir,
            max_batch=max_batch,
        )

    if not rows:
        return {
            "project_id": project_id,
            "enabled": True,
            "shadow": shadow,
            "ingested": 0,
            "endpoints_upserted": 0,
            "signals_recorded": 0,
            "dropped_out_of_scope": 0,
            "skipped_static_assets": 0,
            "last_rowid": start_rowid,
        }

    declarations = asset_scope.load_declarations(conn, project_id)

    # First pass: parse URLs, collect candidate hosts, and enforce scope + intercept rules.
    parsed_rows: list[tuple[dict[str, Any], tuple[str, str, str, str, str] | None]] = []
    candidate_hosts: set[str] = set()
    max_seen_rowid = start_rowid
    for row in rows:
        rowid = int(row["rowid"])
        if rowid > max_seen_rowid:
            max_seen_rowid = rowid
        endpoint_info = _normalize_endpoint_url(row.get("url") or "", row.get("url_template"))
        parsed_rows.append((row, endpoint_info))
        if endpoint_info is not None:
            candidate_hosts.add(endpoint_info[1])

    blocked_set = set(intercept.blocked_hosts(conn, candidate_hosts))

    # Aggregate accepted exchanges by normalized (origin, method, url_template)
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    dropped_out_of_scope = 0
    dropped_blocked = 0
    skipped_static_assets = 0
    ingested_count = 0

    for row, endpoint_info in parsed_rows:
        if endpoint_info is None:
            dropped_out_of_scope += 1
            continue
        host_kind, host, origin_url, norm_path, target_url = endpoint_info
        method = str(row.get("method") or "GET").upper()
        if not _METHOD_RE.match(method):
            dropped_out_of_scope += 1
            continue
        if host in blocked_set:
            dropped_out_of_scope += 1
            dropped_blocked += 1
            continue
        if asset_scope.judge_host(host_kind, host, declarations) != asset_scope.IN_SCOPE:
            dropped_out_of_scope += 1
            continue
        if method in {"GET", "HEAD"} and _is_static_asset_path(norm_path):
            skipped_static_assets += 1
            continue

        route_kind = "declared_template" if ("{" in norm_path and "}" in norm_path) else "exact"
        try:
            obs_input = ObservationInput(
                client_ref="p0",
                kind="endpoint",
                target=target_url,
                method=method,
                route_kind=route_kind,  # type: ignore[arg-type]
                summary="passive traffic",
            )
            topology = asset_identity.normalize(obs_input)
        except ValueError:
            dropped_out_of_scope += 1
            continue

        req_body = (
            _load_blob_if_small(
                project_dir, row.get("req_blob"), bytes(row.get("req_body") or b"")
            )
            if project_dir is not None and row.get("req_blob")
            else bytes(row.get("req_body") or b"")
        )
        resp_body = (
            _load_blob_if_small(
                project_dir, row.get("resp_blob"), bytes(row.get("resp_body") or b"")
            )
            if project_dir is not None and row.get("resp_blob")
            else bytes(row.get("resp_body") or b"")
        )
        req_head = str(row.get("req_head") or "")
        resp_head = str(row.get("resp_head") or "")
        resp_ct = str(row.get("content_type") or "")
        status = int(row.get("status") or 0)
        resp_len = int(row.get("resp_len") if row.get("resp_len") is not None else len(resp_body))
        traffic_id = str(row.get("id") or "")

        slot = extract_identity_slot(req_head)
        key_tree_hash = compute_json_key_tree_hash(resp_body, resp_ct)
        params = extract_parameters(row.get("url") or target_url, norm_path, req_head, req_body)

        ep_key = (origin_url, method, norm_path)
        bucket = grouped.get(ep_key)
        if bucket is None:
            bucket = {
                "origin": origin_url,
                "method": method,
                "url_template": norm_path,
                "target_url": target_url,
                "topology": topology,
                "parameters": [],
                "identity_matrix": {},
                "signals": [],
                "exchange_count": 0,
                "latest_traffic_id": traffic_id,
                "latest_status": status,
                "latest_resp_len": resp_len,
            }
            grouped[ep_key] = bucket

        bucket["parameters"] = _merge_parameters(bucket["parameters"], params)
        _update_slot_entry(
            bucket["identity_matrix"],
            slot,
            status=status,
            json_hash=key_tree_hash,
            resp_len=resp_len,
            traffic_id=traffic_id,
        )
        bucket["exchange_count"] += 1
        bucket["latest_traffic_id"] = traffic_id
        bucket["latest_status"] = status
        bucket["latest_resp_len"] = resp_len
        ingested_count += 1

        if signals_enabled:
            exchange_for_scan = {
                "id": traffic_id,
                "url": row.get("url") or target_url,
                "host": host,
                "method": method,
                "url_template": norm_path,
                "status": status,
                "content_type": resp_ct,
                "req_head": req_head,
                "req_body": req_body,
                "resp_head": resp_head,
                "resp_body": resp_body,
            }
            bucket["signals"].extend(passive_signals.scan_exchange(exchange_for_scan))

    if shadow:
        shadow_signals: list[dict[str, Any]] = []
        seen_sig: set[tuple[str, str]] = set()
        preview_endpoints: list[dict[str, Any]] = []
        for bucket in grouped.values():
            for sig in bucket["signals"]:
                k = (sig["signal_kind"], sig["fingerprint"])
                if k not in seen_sig:
                    seen_sig.add(k)
                    shadow_signals.append(sig)
            preview_endpoints.append(
                {
                    "origin": bucket["origin"],
                    "method": bucket["method"],
                    "url_template": bucket["url_template"],
                    "parameters": bucket["parameters"],
                    "identity_matrix": bucket["identity_matrix"],
                    "exchange_count": bucket["exchange_count"],
                }
            )
        return {
            "project_id": project_id,
            "enabled": True,
            "shadow": True,
            "ingested": ingested_count,
            "endpoints_upserted": 0,
            "endpoints_seen": len(grouped),
            "signals_recorded": 0,
            "signals_detected": len(shadow_signals),
            "dropped_out_of_scope": dropped_out_of_scope,
            "dropped_blocked": dropped_blocked,
            "skipped_static_assets": skipped_static_assets,
            "last_rowid": start_rowid,
            "would_advance_to_rowid": max_seen_rowid,
            "preview_endpoints": preview_endpoints,
            "preview_signals": shadow_signals,
        }

    realm = project_row["asset_realm"] or project_id
    now = utc_now()

    # Phase 1: insert all identities globally ordered by (kind, digest) to match H2 lock ordering.
    unique_identities = {
        (item.kind, item.digest): item
        for bucket in grouped.values()
        for item in bucket["topology"].identities
    }
    identity_ids = {
        key: asset_service.identity_id(conn, realm, unique_identities[key])
        for key in sorted(unique_identities)
    }

    endpoints_upserted = 0
    signals_recorded = 0

    for bucket in grouped.values():
        topology = bucket["topology"]
        ids = [identity_ids[(item.kind, item.digest)] for item in topology.identities]
        host_id = ids[topology.host_index]
        for idx, (aid, ident) in enumerate(zip(ids, topology.identities, strict=True)):
            existing = (
                conn.execute(
                    select(PROJECT_ASSETS).where(
                        PROJECT_ASSETS.c.project_id == project_id,
                        PROJECT_ASSETS.c.asset_id == aid,
                    )
                )
                .mappings()
                .one_or_none()
            )
            actual_host = aid if ident.kind in {"domain", "ip"} else host_id
            if existing:
                # Preserve existing role; only upgrade scope_status from unknown -> in_scope.
                conn.execute(
                    update(PROJECT_ASSETS)
                    .where(PROJECT_ASSETS.c.pk_id == existing["pk_id"])
                    .values(
                        last_seen_at=now,
                        **(
                            {"scope_status": asset_scope.IN_SCOPE}
                            if existing["scope_status"] == asset_scope.UNKNOWN
                            else {}
                        ),
                    )
                )
            else:
                conn.execute(
                    insert(PROJECT_ASSETS)
                    .values(
                        project_id=project_id,
                        asset_id=aid,
                        host_asset_id=actual_host,
                        root_asset_id=None,
                        domain_level=None,
                        role="passive" if idx == topology.target_index else "derived",
                        scope_status=asset_scope.IN_SCOPE,
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                    .on_duplicate_key_update(last_seen_at=now)
                )
        for src, dst, kind in topology.relations:
            asset_service.ensure_link(
                conn,
                t.investigation_asset_relations,
                id=asset_service.new_id("ar"),
                project_id=project_id,
                src_asset_id=ids[src],
                dst_asset_id=ids[dst],
                kind=kind,
                basis="identity_v1",
            )

        endpoint_asset_id = ids[topology.target_index]
        prev_attrs = _previous_passive_attrs(conn, project_id, endpoint_asset_id)
        merged_params = _merge_parameters(
            prev_attrs.get("parameters") or [], bucket["parameters"]
        )
        merged_matrix = _merge_identity_matrices(
            prev_attrs.get("identity_matrix"), bucket["identity_matrix"]
        )
        total_exchanges = int(prev_attrs.get("exchange_count") or 0) + bucket["exchange_count"]
        slot_names = ",".join(sorted(merged_matrix.keys()))
        statuses = sorted(
            {
                st
                for sdata in merged_matrix.values()
                for st in (sdata.get("statuses") or [])
            }
        )
        status_str = ",".join(str(s) for s in statuses) or str(bucket["latest_status"])
        obs_id = asset_service.new_id("o")
        carried = asset_service.carried_attrs(conn, project_id, endpoint_asset_id)

        conn.execute(
            insert(OBS).values(
                id=obs_id,
                project_id=project_id,
                asset_id=endpoint_asset_id,
                run_id=PASSIVE_RUN_ID,
                attempt=0,
                intent_id=PASSIVE_INTENT_ID,
                source_kind=PASSIVE_SOURCE_KIND,
                summary=(
                    f"被动流量摄取：{bucket['method']} {bucket['target_url']} | "
                    f"slots={slot_names} | params={len(merged_params)} | status={status_str}"
                )[:1000],
                attributes_json={
                    "source_kind": PASSIVE_SOURCE_KIND,
                    "method": bucket["method"],
                    "url_template": bucket["url_template"],
                    "parameters": merged_params,
                    "identity_matrix": merged_matrix,
                    "exchange_count": total_exchanges,
                    "latest_traffic_id": bucket["latest_traffic_id"],
                    "status_code": bucket["latest_status"],
                    "content_length": bucket["latest_resp_len"],
                    **carried,
                },
                created_at=now,
            )
        )
        endpoints_upserted += 1

        if signals_enabled and bucket["signals"]:
            inserted_sigs = passive_signals.record_signals(
                conn, project_id, bucket["signals"], asset_id=endpoint_asset_id
            )
            signals_recorded += len(inserted_sigs)

    if endpoints_upserted > 0:
        asset_service.changed(conn, project_id)

    if max_seen_rowid > start_rowid:
        conn.execute(
            update(PROJECTS)
            .where(PROJECTS.c.project_id == project_id)
            .values(passive_traffic_rowid=max_seen_rowid)
        )

    return {
        "project_id": project_id,
        "enabled": True,
        "shadow": False,
        "ingested": ingested_count,
        "endpoints_upserted": endpoints_upserted,
        "signals_recorded": signals_recorded,
        "dropped_out_of_scope": dropped_out_of_scope,
        "dropped_blocked": dropped_blocked,
        "skipped_static_assets": skipped_static_assets,
        "last_rowid": max_seen_rowid,
    }


def passive_overview(conn, project_id: str, limit: int = 25) -> dict[str, Any]:
    """Summarize multi-identity response matrices & passive signals for Decide."""
    capped_limit = max(1, min(int(limit), 100))
    last_rowid = int(
        conn.execute(
            select(PROJECTS.c.passive_traffic_rowid).where(
                PROJECTS.c.project_id == project_id
            )
        ).scalar_one_or_none()
        or 0
    )

    # Latest passive observation per in-scope endpoint asset.
    latest_pk_subq = (
        select(
            OBS.c.asset_id,
            func.max(OBS.c.pk_id).label("max_pk"),
        )
        .where(
            OBS.c.project_id == project_id,
            OBS.c.source_kind == PASSIVE_SOURCE_KIND,
        )
        .group_by(OBS.c.asset_id)
        .subquery()
    )

    rows = (
        conn.execute(
            select(
                OBS.c.asset_id,
                OBS.c.attributes_json,
                OBS.c.created_at,
                ASSETS.c.label,
                PROJECT_ASSETS.c.role,
                PROJECT_ASSETS.c.scope_status,
            )
            .join(latest_pk_subq, OBS.c.pk_id == latest_pk_subq.c.max_pk)
            .join(ASSETS, ASSETS.c.id == OBS.c.asset_id)
            .join(
                PROJECT_ASSETS,
                (PROJECT_ASSETS.c.project_id == OBS.c.project_id)
                & (PROJECT_ASSETS.c.asset_id == OBS.c.asset_id),
            )
            .where(PROJECT_ASSETS.c.scope_status == asset_scope.IN_SCOPE)
            .order_by(OBS.c.pk_id.desc())
        )
        .mappings()
        .all()
    )

    endpoint_entries: list[dict[str, Any]] = []
    diff_count = 0
    for row in rows:
        attrs = _parse_json_mapping(row["attributes_json"]) or {}
        matrix = attrs.get("identity_matrix") or {}
        diff_reasons = _matrix_diff_reasons(matrix)
        has_diff = bool(diff_reasons)
        if has_diff:
            diff_count += 1
        endpoint_entries.append(
            {
                "asset_id": row["asset_id"],
                "label": row["label"],
                "role": row["role"],
                "method": attrs.get("method"),
                "url_template": attrs.get("url_template"),
                "parameters": (attrs.get("parameters") or [])[:MAX_PARAMS_PER_ENDPOINT],
                "identity_matrix": matrix,
                "has_identity_diff": has_diff,
                "diff_reasons": diff_reasons,
                "exchange_count": int(attrs.get("exchange_count") or 0),
                "updated_at": (
                    row["created_at"].isoformat()
                    if hasattr(row["created_at"], "isoformat")
                    else row["created_at"]
                ),
            }
        )

    # Prioritize endpoints with multi-identity diffs, then more observed slots, then recency.
    endpoint_entries.sort(
        key=lambda item: (
            0 if item["has_identity_diff"] else 1,
            -len(item["identity_matrix"]),
        )
    )

    signals = passive_signals.list_signals(conn, project_id, limit=capped_limit)
    kind_counts_rows = conn.execute(
        select(SIGNALS.c.signal_kind, func.count())
        .where(SIGNALS.c.project_id == project_id)
        .group_by(SIGNALS.c.signal_kind)
    ).all()
    counts_by_kind = {str(kind): int(cnt) for kind, cnt in kind_counts_rows}
    total_signals = sum(counts_by_kind.values())

    return {
        "project_id": project_id,
        "last_rowid": last_rowid,
        "endpoint_count": len(endpoint_entries),
        "multi_identity_diff_count": diff_count,
        "endpoints": endpoint_entries[:capped_limit],
        "signal_count": total_signals,
        "signal_counts_by_kind": counts_by_kind,
        "signals": signals,
    }
