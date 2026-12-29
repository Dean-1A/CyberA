"""Verified Playbook Memory, Shadow Regression Gate, and Cross-Project Retest Knowledge.

Implements the strict "Verify -> Redact -> Shadow-Evaluate -> Mount" admission pipeline
backed by ``investigation_playbooks`` (Roadmap Phase 4, #8, #10):

1. ``propose_playbook``: enforces dual provenance verification
   (``skeptic_verified=True`` and ``human_confirmed=True``) plus a zero-PII /
   zero-sensitive-info redaction gate before persisting a ``candidate`` playbook.
2. ``evaluate_playbook_shadow``: compares candidate vs baseline metrics under
   controlled variables (fixed model, policy, and budget), blocking any
   false-positive regression and requiring measurable detection gain or cost
   reduction before promoting to ``shadow_passed`` (or ``active``).
3. ``activate_playbook``: allows activating only playbooks that passed the
   Shadow regression gate.
4. ``match_playbooks``: strictly namespace-isolated matching by technology
   stack, WAF type, and auth architecture; honors the ``playbook_memory``
   project feature flag for instant rollback.
5. ``cross_project_asset_diff`` & ``generate_retest_template``: tenant- and
   realm-scoped cross-project asset diffs and sanitized regression retest
   template generation for remediated vulnerabilities.
"""

from __future__ import annotations

import json
import math
import re
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import and_, desc, func, insert, select, update

from cyber_agent.core.errors import (
    InvalidInput,
    PermissionDenied,
    ResourceMissing,
    StateConflict,
)
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import validate_namespace
from cyber_agent.scenarios.investigation.capability_flags import is_enabled

PLAYBOOKS = t.investigation_playbooks
ASSETS = t.investigation_assets
MEMBERS = t.investigation_project_assets
OBS = t.investigation_asset_observations
PROJECTS = t.projects
INV_PROJECTS = t.investigation_projects

PLAYBOOK_KINDS = frozenset({"tactic", "retest_template", "false_positive_pattern"})
PLAYBOOK_STATUSES = frozenset({"candidate", "shadow_passed", "active", "retired"})
REMEDIATED_RETEST_STATUSES = frozenset(
    {"fixed", "remediated", "resolved", "verified_fixed"}
)
ALLOWED_SAFE_MEASUREMENT_FIELDS = (
    "root_domain",
    "status_code",
    "page_title",
    "content_length",
)
MAX_MATCH_CANDIDATE_ROWS = 500
_IN_CHUNK_SIZE = 500

# Explicit placeholder formats allowed in abstract templates (e.g. "<ACCOUNT_B_TOKEN>").
_PLACEHOLDER_RE = re.compile(
    r"^(?:<[A-Z0-9_.\-:]+>|\{\{[A-Z0-9_.\-:]+\}\}|REDACTED|\[REDACTED\]|\*{3,})$",
    re.IGNORECASE,
)

# Dict keys whose concrete (non-placeholder) values indicate sensitive data or internal scope leakage.
_SENSITIVE_KEY_NAMES = frozenset(
    {
        "cookie",
        "cookies",
        "set_cookie",
        "set-cookie",
        "authorization",
        "auth_header",
        "bearer_token",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "session_id",
        "jsessionid",
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_key",
        "api_key",
        "apikey",
        "access_key",
        "access_key_id",
        "private_key",
        "client_secret",
        "aksk",
        "project_id",
        "source_project_id",
        "email",
        "user_email",
        "internal_ip",
        "private_ip",
    }
)

# Ordered regex rules scanning free text for PII / credentials / internal identifiers.
_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE),
    ),
    (
        "authorization_header",
        re.compile(
            r"(?i)\bauthorization\s*[:=]\s*(?:bearer|basic|token|digest)\s+"
            r"(?!<[^>]+>|\{\{[^}]+\}\}|REDACTED\b)[A-Za-z0-9._\-+/=]{6,}"
        ),
    ),
    (
        "bearer_token",
        re.compile(
            r"(?i)\bbearer\s+(?!<[^>]+>|\{\{[^}]+\}\}|REDACTED\b)[A-Za-z0-9._\-+/=]{8,}"
        ),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*\b"),
    ),
    (
        "cookie_header",
        re.compile(
            r"(?i)\b(?:set-)?cookie\s*:[ \t]*(?!<[^>]+>|\{\{[^}]+\}\}|REDACTED\b)[^\s\r\n;][^\r\n;]{2,}"
        ),
    ),
    (
        "session_cookie_value",
        re.compile(
            r"(?i)\b(?:JSESSIONID|PHPSESSID|ASP\.NET_SessionId|connect\.sid|sessionid|"
            r"session_token|csrftoken)\s*=\s*(?!<[^>]+>|\{\{[^}]+\}\}|REDACTED\b)"
            r"[A-Za-z0-9._\-+/=%]{6,}"
        ),
    ),
    (
        "cloud_aksk",
        re.compile(
            r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,}|"
            r"ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|"
            r"xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z\-_]{20,}|"
            r"sk-(?:live-|test-|proj-)?[A-Za-z0-9_\-]{16,})\b"
        ),
    ),
    (
        "api_key_or_secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?key(?:_id)?|app[_-]?secret|"
            r"client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|"
            r"refresh[_-]?token)\s*[:=]\s*['\"]?"
            r"(?!<[^>]+>|\{\{[^}]+\}\}|REDACTED\b)[A-Za-z0-9._\-+/=]{8,}['\"]?"
        ),
    ),
    (
        "password_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['\"]?"
            r"(?!<[^>]+>|\{\{[^}]+\}\}|REDACTED\b)[^\s'\"<>]{4,}['\"]?"
        ),
    ),
    (
        "private_ip",
        re.compile(
            r"(?<![0-9.])("
            r"10(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|"
            r"172\.(?:1[6-9]|2\d|3[01])(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}|"
            r"192\.168(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}|"
            r"127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|"
            r"169\.254(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}"
            r")(?![0-9.])"
        ),
    ),
    (
        "internal_project_id",
        re.compile(r"\bproj_[A-Za-z0-9_\-]{6,}\b"),
    ),
    (
        "email_address",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    ),
)

_URL_SCHEME_HOST_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://[^/?#]+")
_UUID_SEG_RE = re.compile(
    r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)"
)
_NUMERIC_SEG_RE = re.compile(r"/\d{2,}(?=/|$)")


def _require_namespace(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidInput("namespace must be a non-empty string")
    try:
        return validate_namespace(value)
    except ValueError as exc:
        raise InvalidInput(str(exc)) from None


def _normalize_optional_tag(value: str | None, *, field: str, max_len: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise InvalidInput(f"{field} must be a string")
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if len(cleaned) > max_len:
        raise InvalidInput(f"{field} exceeds maximum length of {max_len}")
    return cleaned


def _normalize_tech_stack(value: str | Sequence[str]) -> str:
    if isinstance(value, str):
        raw_items = re.split(r"[,;]+", value)
    elif isinstance(value, Sequence):
        raw_items = []
        for item in value:
            if not isinstance(item, str):
                raise InvalidInput("tech_stack entries must be strings")
            raw_items.extend(re.split(r"[,;]+", item))
    else:
        raise InvalidInput("tech_stack must be a string or sequence of strings")

    tokens: list[str] = []
    seen: set[str] = set()
    for raw in raw_items:
        token = raw.strip().lower()
        if token and token not in seen:
            seen.add(token)
            tokens.append(token)
    if not tokens:
        raise InvalidInput("tech_stack must contain at least one technology")
    joined = ",".join(tokens)
    if len(joined) > 128:
        raise InvalidInput("tech_stack exceeds maximum length of 128 characters")
    return joined


def _tech_tokens(values: str | Sequence[str]) -> set[str]:
    if isinstance(values, str):
        items = re.split(r"[,;]+", values)
    else:
        items = []
        for item in values:
            if isinstance(item, str):
                items.extend(re.split(r"[,;]+", item))
    tokens: set[str] = set()
    for raw in items:
        cleaned = raw.strip().lower()
        if not cleaned:
            continue
        tokens.add(cleaned)
        # Strip trailing version tokens such as "nginx/1.24" or "spring-boot 3.2".
        base = re.split(r"[/\s]+", cleaned, maxsplit=1)[0]
        if base:
            tokens.add(base)
    return tokens


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    return bool(_PLACEHOLDER_RE.fullmatch(stripped))


def find_sensitive_leaks(payload: Any, *, field_path: str = "root") -> list[dict[str, str]]:
    """Recursively scan arbitrary JSON-compatible payloads for PII or secrets.

    Returns a list of ``{"category": ..., "path": ...}`` dicts without ever
    echoing the raw secret value.
    """
    violations: list[dict[str, str]] = []

    def _scan(node: Any, path: str) -> None:
        if isinstance(node, str):
            for category, pattern in _SENSITIVE_PATTERNS:
                if pattern.search(node):
                    violations.append({"category": category, "path": path})
            return
        if isinstance(node, Mapping):
            for raw_key, val in node.items():
                key = str(raw_key)
                child_path = f"{path}.{key}"
                normalized_key = key.strip().lower().replace("-", "_")
                if normalized_key in _SENSITIVE_KEY_NAMES:
                    if isinstance(val, str):
                        if not _is_placeholder(val):
                            violations.append(
                                {"category": f"sensitive_field:{normalized_key}", "path": child_path}
                            )
                            continue
                    elif val is not None and not isinstance(val, bool):
                        violations.append(
                            {"category": f"sensitive_field:{normalized_key}", "path": child_path}
                        )
                        continue
                _scan(key, f"{path}.<key:{key}>")
                _scan(val, child_path)
            return
        if isinstance(node, (list, tuple, set)):
            for idx, item in enumerate(node):
                _scan(item, f"{path}[{idx}]")

    _scan(payload, field_path)
    # Deduplicate while preserving deterministic order.
    deduped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in violations:
        key = (item["category"], item["path"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def assert_sanitized_playbook(
    *,
    title: str,
    content: Mapping[str, Any],
    provenance: Mapping[str, Any],
) -> None:
    """Reject any playbook payload containing raw credentials, PII, or internal IDs."""
    violations: list[dict[str, str]] = []
    violations.extend(find_sensitive_leaks(title, field_path="title"))
    violations.extend(find_sensitive_leaks(content, field_path="content"))
    violations.extend(find_sensitive_leaks(provenance, field_path="provenance"))
    if violations:
        summary = ", ".join(f"{v['category']}@{v['path']}" for v in violations[:8])
        raise InvalidInput(
            f"playbook failed zero-PII/redaction gate ({len(violations)} violation(s): {summary})"
        )


def _sanitize_text(text: str) -> str:
    """Scrub sensitive patterns from free text for retest template derivation."""
    scrubbed = text
    for _, pattern in _SENSITIVE_PATTERNS:
        scrubbed = pattern.sub("<REDACTED>", scrubbed)
    return scrubbed


def _generalize_endpoint_template(raw_url_or_path: str) -> str:
    """Convert a concrete URL/path into a host-free generalized path template."""
    path = _URL_SCHEME_HOST_RE.sub("", raw_url_or_path.strip())
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path if path else "/"
    path = _UUID_SEG_RE.sub("/{uuid}", path)
    path = _NUMERIC_SEG_RE.sub("/{id}", path)
    return _sanitize_text(path)


def _parse_json_dict(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return None
    return dict(value) if isinstance(value, Mapping) else None


def _require_ascii_id(value: str, field: str, *, max_len: int = 128) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > max_len
        or not value.strip().isascii()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value.strip())
    ):
        raise InvalidInput(
            f"{field} must be a non-empty printable ASCII string (<= {max_len} chars)"
        )
    return value.strip()


def _serialize_playbook(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "namespace": row["namespace"],
        "playbook_kind": row["playbook_kind"],
        "tech_stack": row["tech_stack"],
        "waf_type": row["waf_type"],
        "auth_arch": row["auth_arch"],
        "title": row["title"],
        "status": row["status"],
        "provenance": _parse_json_dict(row["provenance_json"]) or {},
        "content": _parse_json_dict(row["content_json"]) or {},
        "shadow_eval": _parse_json_dict(row["shadow_eval_json"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _fetch_playbook_row(conn, namespace: str, playbook_id: str) -> Mapping[str, Any]:
    ns = _require_namespace(namespace)
    pid = _require_ascii_id(playbook_id, "playbook_id")
    row = (
        conn.execute(
            select(PLAYBOOKS).where(
                PLAYBOOKS.c.namespace == ns,
                PLAYBOOKS.c.id == pid,
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise ResourceMissing(f"playbook not found: {pid}")
    return row


def propose_playbook(
    conn,
    namespace: str,
    *,
    playbook_kind: str,
    tech_stack: str | Sequence[str],
    title: str,
    content: dict[str, Any],
    provenance: dict[str, Any],
    waf_type: str | None = None,
    auth_arch: str | None = None,
) -> dict[str, Any]:
    """Propose a verified, sanitized playbook as a ``candidate`` pending Shadow evaluation.

    Enforces:
    - ``playbook_kind`` in ``("tactic", "retest_template", "false_positive_pattern")``
    - Dual verification provenance: ``skeptic_verified=True`` AND ``human_confirmed=True``
    - Zero-PII / zero-sensitive-info redaction gate on title, content, and provenance
    """
    ns = _require_namespace(namespace)
    if playbook_kind not in PLAYBOOK_KINDS:
        raise InvalidInput(
            f"unsupported playbook_kind: {playbook_kind!r}; expected one of {sorted(PLAYBOOK_KINDS)}"
        )
    if not isinstance(title, str) or not title.strip():
        raise InvalidInput("title must be a non-empty string")
    cleaned_title = title.strip()
    if len(cleaned_title) > 200:
        raise InvalidInput("title exceeds maximum length of 200 characters")
    if not isinstance(content, Mapping) or not content:
        raise InvalidInput("content must be a non-empty JSON object")
    if not isinstance(provenance, Mapping):
        raise InvalidInput("provenance must be a JSON object")

    # Strict admission provenance gate: requires BOTH Skeptic Verifier AND human confirmation.
    if provenance.get("skeptic_verified") is not True:
        raise InvalidInput(
            "playbook admission rejected: provenance.skeptic_verified must be True"
        )
    if provenance.get("human_confirmed") is not True:
        raise InvalidInput(
            "playbook admission rejected: provenance.human_confirmed must be True"
        )

    normalized_stack = _normalize_tech_stack(tech_stack)
    normalized_waf = _normalize_optional_tag(waf_type, field="waf_type", max_len=64)
    normalized_auth = _normalize_optional_tag(auth_arch, field="auth_arch", max_len=64)

    # Zero-PII / Zero-Sensitive-Info redaction gate.
    assert_sanitized_playbook(
        title=cleaned_title,
        content=content,
        provenance=provenance,
    )

    now = utc_now()
    playbook_id = f"pb_{uuid.uuid4().hex[:16]}"
    payload = {
        "id": playbook_id,
        "namespace": ns,
        "playbook_kind": playbook_kind,
        "tech_stack": normalized_stack,
        "waf_type": normalized_waf,
        "auth_arch": normalized_auth,
        "title": cleaned_title,
        "status": "candidate",
        "provenance_json": dict(provenance),
        "content_json": dict(content),
        "shadow_eval_json": None,
        "created_at": now,
        "updated_at": now,
    }
    conn.execute(insert(PLAYBOOKS).values(**payload))
    return _serialize_playbook(payload)


def _extract_ratio(
    metrics: Mapping[str, Any],
    *,
    label: str,
    num_keys: Sequence[str],
    denom_keys: Sequence[str],
) -> dict[str, Any]:
    numerator = None
    denominator = None
    for key in num_keys:
        if key in metrics and metrics[key] is not None:
            numerator = metrics[key]
            break
    for key in denom_keys:
        if key in metrics and metrics[key] is not None:
            denominator = metrics[key]
            break
    if numerator is None or denominator is None:
        raise InvalidInput(
            f"{label} metrics must include numerator ({'/'.join(num_keys)}) "
            f"and denominator ({'/'.join(denom_keys)})"
        )
    if isinstance(numerator, bool) or isinstance(denominator, bool):
        raise InvalidInput(f"{label} numerator/denominator must be integers, not bool")
    try:
        num = int(numerator)
        denom = int(denominator)
    except (TypeError, ValueError) as exc:
        raise InvalidInput(f"{label} numerator/denominator must be numeric") from exc
    if denom <= 0:
        raise InvalidInput(f"{label} denominator must be > 0")
    if num < 0 or num > denom:
        raise InvalidInput(f"{label} numerator ({num}) must be within [0, {denom}]")
    return {
        "numerator": num,
        "denominator": denom,
        "rate": num / denom,
    }


def _extract_cost_metrics(metrics: Mapping[str, Any], detected_num: int) -> dict[str, Any]:
    verified = metrics.get("machine_reproduced_findings", metrics.get("verified_findings", detected_num))
    verified_count = int(verified) if verified is not None and not isinstance(verified, bool) else detected_num
    if verified_count < 0:
        raise InvalidInput("verified_findings must be >= 0")

    tokens_per_finding: float | None = None
    tokens_numerator: int | None = None
    if metrics.get("tokens_per_finding") is not None:
        val = float(metrics["tokens_per_finding"])
        if val < 0 or not math.isfinite(val):
            raise InvalidInput("tokens_per_finding must be a finite non-negative number")
        tokens_per_finding = val
    elif metrics.get("net_tokens") is not None or metrics.get("tokens_used") is not None:
        raw_tokens = metrics.get("net_tokens", metrics.get("tokens_used"))
        tokens_numerator = int(raw_tokens)
        if tokens_numerator < 0:
            raise InvalidInput("net_tokens must be >= 0")
        if verified_count > 0:
            tokens_per_finding = tokens_numerator / verified_count

    minutes_per_finding: float | None = None
    minutes_numerator: float | None = None
    if metrics.get("minutes_per_finding") is not None:
        val = float(metrics["minutes_per_finding"])
        if val < 0 or not math.isfinite(val):
            raise InvalidInput("minutes_per_finding must be a finite non-negative number")
        minutes_per_finding = val
    elif metrics.get("wall_clock_minutes") is not None:
        minutes_numerator = float(metrics["wall_clock_minutes"])
        if minutes_numerator < 0 or not math.isfinite(minutes_numerator):
            raise InvalidInput("wall_clock_minutes must be finite and >= 0")
        if verified_count > 0:
            minutes_per_finding = minutes_numerator / verified_count
    elif metrics.get("duration_seconds") is not None:
        minutes_numerator = float(metrics["duration_seconds"]) / 60.0
        if minutes_numerator < 0 or not math.isfinite(minutes_numerator):
            raise InvalidInput("duration_seconds must be finite and >= 0")
        if verified_count > 0:
            minutes_per_finding = minutes_numerator / verified_count

    return {
        "verified_findings": verified_count,
        "net_tokens": tokens_numerator,
        "tokens_per_finding": tokens_per_finding,
        "wall_clock_minutes": minutes_numerator,
        "minutes_per_finding": minutes_per_finding,
    }


def _check_controlled_variables(
    baseline_metrics: Mapping[str, Any],
    candidate_metrics: Mapping[str, Any],
) -> dict[str, Any]:
    controls: dict[str, Any] = {}
    for key in ("model_version", "policy_version", "budget_limit"):
        base_val = baseline_metrics.get(key)
        cand_val = candidate_metrics.get(key)
        if base_val is not None or cand_val is not None:
            if base_val != cand_val:
                raise InvalidInput(
                    f"shadow evaluation requires identical {key} "
                    f"(baseline={base_val!r}, candidate={cand_val!r})"
                )
            controls[key] = base_val
    return controls


def evaluate_playbook_shadow(
    conn,
    namespace: str,
    playbook_id: str,
    *,
    baseline_metrics: Mapping[str, Any],
    candidate_metrics: Mapping[str, Any],
    min_detection_gain: float = 0.0,
    max_fp_regression: float = 0.0,
    min_cost_reduction: float = 0.0,
    auto_activate: bool = False,
) -> dict[str, Any]:
    """Run the Shadow regression gate comparing candidate vs baseline metrics.

    Requires:
    - Fixed controlled variables (``model_version``, ``policy_version``, ``budget_limit``)
      when supplied.
    - No false-positive regression: ``candidate_fp_rate <= baseline_fp_rate + max_fp_regression``.
    - No detection regression (``candidate_detection_rate >= baseline_detection_rate``).
    - Measurable improvement: higher detection rate OR lower tokens/time per verified finding,
      respecting ``min_detection_gain`` and ``min_cost_reduction``.
    """
    ns = _require_namespace(namespace)
    row = _fetch_playbook_row(conn, ns, playbook_id)

    for name, val in (
        ("min_detection_gain", min_detection_gain),
        ("max_fp_regression", max_fp_regression),
        ("min_cost_reduction", min_cost_reduction),
    ):
        if val < 0 or not math.isfinite(val):
            raise InvalidInput(f"{name} must be finite and >= 0")

    controls = _check_controlled_variables(baseline_metrics, candidate_metrics)

    base_det = _extract_ratio(
        baseline_metrics,
        label="baseline detection",
        num_keys=("detected_findings", "detected_positives", "true_positives"),
        denom_keys=("total_findings", "total_positives", "total_targets"),
    )
    cand_det = _extract_ratio(
        candidate_metrics,
        label="candidate detection",
        num_keys=("detected_findings", "detected_positives", "true_positives"),
        denom_keys=("total_findings", "total_positives", "total_targets"),
    )
    base_fp = _extract_ratio(
        baseline_metrics,
        label="baseline false_positive",
        num_keys=("false_positives", "fp_count", "leaked_negative_controls"),
        denom_keys=("total_negative_controls", "total_reported", "fp_denominator"),
    )
    cand_fp = _extract_ratio(
        candidate_metrics,
        label="candidate false_positive",
        num_keys=("false_positives", "fp_count", "leaked_negative_controls"),
        denom_keys=("total_negative_controls", "total_reported", "fp_denominator"),
    )

    base_cost = _extract_cost_metrics(baseline_metrics, base_det["numerator"])
    cand_cost = _extract_cost_metrics(candidate_metrics, cand_det["numerator"])

    detection_gain = cand_det["rate"] - base_det["rate"]
    fp_delta = cand_fp["rate"] - base_fp["rate"]

    token_cost_reduction: float | None = None
    if (
        base_cost["tokens_per_finding"] is not None
        and cand_cost["tokens_per_finding"] is not None
        and base_cost["tokens_per_finding"] > 0
    ):
        token_cost_reduction = (
            base_cost["tokens_per_finding"] - cand_cost["tokens_per_finding"]
        ) / base_cost["tokens_per_finding"]

    time_cost_reduction: float | None = None
    if (
        base_cost["minutes_per_finding"] is not None
        and cand_cost["minutes_per_finding"] is not None
        and base_cost["minutes_per_finding"] > 0
    ):
        time_cost_reduction = (
            base_cost["minutes_per_finding"] - cand_cost["minutes_per_finding"]
        ) / base_cost["minutes_per_finding"]

    cost_reductions = [
        v for v in (token_cost_reduction, time_cost_reduction) if v is not None
    ]
    best_cost_reduction = max(cost_reductions) if cost_reductions else None

    eps = 1e-12
    failure_reasons: list[str] = []

    if fp_delta > max_fp_regression + eps:
        failure_reasons.append(
            f"false_positive_regression: candidate={cand_fp['rate']:.4f} "
            f"({cand_fp['numerator']}/{cand_fp['denominator']}) vs "
            f"baseline={base_fp['rate']:.4f} ({base_fp['numerator']}/{base_fp['denominator']}), "
            f"delta={fp_delta:+.4f} > max_fp_regression={max_fp_regression:.4f}"
        )

    if detection_gain < -eps:
        failure_reasons.append(
            f"detection_regression: candidate={cand_det['rate']:.4f} "
            f"({cand_det['numerator']}/{cand_det['denominator']}) < "
            f"baseline={base_det['rate']:.4f} ({base_det['numerator']}/{base_det['denominator']})"
        )

    detection_gain_met = (
        detection_gain >= min_detection_gain - eps
        if min_detection_gain > 0
        else detection_gain > eps
    )
    cost_reduction_met = best_cost_reduction is not None and (
        best_cost_reduction >= min_cost_reduction - eps
        if min_cost_reduction > 0
        else best_cost_reduction > eps
    )

    if min_detection_gain > 0 and min_cost_reduction > 0:
        if not detection_gain_met:
            failure_reasons.append(
                f"insufficient_detection_gain: delta={detection_gain:+.4f} < {min_detection_gain:.4f}"
            )
        if not cost_reduction_met:
            failure_reasons.append(
                f"insufficient_cost_reduction: best={best_cost_reduction} < {min_cost_reduction:.4f}"
            )
    elif min_detection_gain > 0:
        if not detection_gain_met:
            failure_reasons.append(
                f"insufficient_detection_gain: delta={detection_gain:+.4f} < {min_detection_gain:.4f}"
            )
    elif min_cost_reduction > 0:
        if not cost_reduction_met:
            failure_reasons.append(
                f"insufficient_cost_reduction: best={best_cost_reduction} < {min_cost_reduction:.4f}"
            )
    else:
        if not (detection_gain_met or cost_reduction_met):
            failure_reasons.append(
                "no_measurable_improvement: requires higher detection rate or lower tokens/time per verified finding"
            )

    passed = len(failure_reasons) == 0
    now = utc_now()
    shadow_eval = {
        "passed": passed,
        "failure_reasons": failure_reasons,
        "evaluated_at": now.isoformat(),
        "controls": controls,
        "thresholds": {
            "min_detection_gain": min_detection_gain,
            "max_fp_regression": max_fp_regression,
            "min_cost_reduction": min_cost_reduction,
        },
        "baseline": {
            "detection": base_det,
            "false_positive": base_fp,
            "cost": base_cost,
        },
        "candidate": {
            "detection": cand_det,
            "false_positive": cand_fp,
            "cost": cand_cost,
        },
        "deltas": {
            "detection_gain": detection_gain,
            "fp_delta": fp_delta,
            "token_cost_reduction": token_cost_reduction,
            "time_cost_reduction": time_cost_reduction,
            "best_cost_reduction": best_cost_reduction,
        },
    }

    if passed:
        new_status = "active" if auto_activate else "shadow_passed"
    else:
        new_status = "candidate"

    conn.execute(
        update(PLAYBOOKS)
        .where(PLAYBOOKS.c.namespace == ns, PLAYBOOKS.c.id == playbook_id)
        .values(
            status=new_status,
            shadow_eval_json=shadow_eval,
            updated_at=now,
        )
    )
    updated = dict(row)
    updated["status"] = new_status
    updated["shadow_eval_json"] = shadow_eval
    updated["updated_at"] = now
    return _serialize_playbook(updated)


def activate_playbook(conn, namespace: str, playbook_id: str) -> dict[str, Any]:
    """Promote a ``shadow_passed`` playbook to ``active``.

    Rejects un-evaluated ``candidate`` playbooks or failed evaluations.
    """
    ns = _require_namespace(namespace)
    row = _fetch_playbook_row(conn, ns, playbook_id)
    shadow_eval = _parse_json_dict(row["shadow_eval_json"]) or {}
    if row["status"] == "active" and shadow_eval.get("passed") is True:
        return _serialize_playbook(row)
    if row["status"] != "shadow_passed" or shadow_eval.get("passed") is not True:
        raise StateConflict(
            f"playbook {playbook_id} cannot be activated from status={row['status']!r}; "
            "it must pass evaluate_playbook_shadow first"
        )
    now = utc_now()
    conn.execute(
        update(PLAYBOOKS)
        .where(PLAYBOOKS.c.namespace == ns, PLAYBOOKS.c.id == playbook_id)
        .values(status="active", updated_at=now)
    )
    updated = dict(row)
    updated["status"] = "active"
    updated["updated_at"] = now
    return _serialize_playbook(updated)


def retire_playbook(conn, namespace: str, playbook_id: str) -> dict[str, Any]:
    """Retire a playbook so it is no longer mounted in new projects."""
    ns = _require_namespace(namespace)
    row = _fetch_playbook_row(conn, ns, playbook_id)
    now = utc_now()
    conn.execute(
        update(PLAYBOOKS)
        .where(PLAYBOOKS.c.namespace == ns, PLAYBOOKS.c.id == playbook_id)
        .values(status="retired", updated_at=now)
    )
    updated = dict(row)
    updated["status"] = "retired"
    updated["updated_at"] = now
    return _serialize_playbook(updated)


def match_playbooks(
    conn,
    namespace: str,
    *,
    technologies: Sequence[str] = (),
    waf_type: str | None = None,
    auth_arch: str | None = None,
    playbook_kind: str | None = None,
    flags: dict[str, bool | str] | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Return active namespace-scoped playbooks matching target stack, ranked by specificity.

    Returns ``[]`` immediately when ``playbook_memory`` feature flag is disabled
    (instant project-level rollback).
    """
    if not is_enabled(flags, "playbook_memory"):
        return []
    ns = _require_namespace(namespace)
    if playbook_kind is not None and playbook_kind not in PLAYBOOK_KINDS:
        raise InvalidInput(f"unsupported playbook_kind: {playbook_kind!r}")
    if limit <= 0:
        return []

    target_techs = _tech_tokens(technologies)
    target_waf = _normalize_optional_tag(waf_type, field="waf_type", max_len=64)
    target_auth = _normalize_optional_tag(auth_arch, field="auth_arch", max_len=64)

    if not target_techs and target_waf is None and target_auth is None:
        return []

    stmt = select(PLAYBOOKS).where(
        PLAYBOOKS.c.namespace == ns,
        PLAYBOOKS.c.status == "active",
    )
    if playbook_kind is not None:
        stmt = stmt.where(PLAYBOOKS.c.playbook_kind == playbook_kind)
    effective_limit = min(int(limit), MAX_MATCH_CANDIDATE_ROWS)
    scan_limit = min(max(effective_limit * 20, 200), MAX_MATCH_CANDIDATE_ROWS)
    stmt = stmt.order_by(desc(PLAYBOOKS.c.updated_at), PLAYBOOKS.c.id).limit(scan_limit)
    rows = list(conn.execute(stmt).mappings())

    ranked: list[tuple[tuple[int, int, int, str], dict[str, Any]]] = []
    for row in rows:
        pb_techs = _tech_tokens(row["tech_stack"] or "")
        pb_waf = row["waf_type"]
        pb_auth = row["auth_arch"]

        # Specific WAF/auth playbooks only apply when the target matches them.
        if pb_waf is not None and pb_waf != target_waf:
            continue
        if pb_auth is not None and pb_auth != target_auth:
            continue

        matched_techs = sorted(target_techs & pb_techs)
        waf_matched = pb_waf is not None and pb_waf == target_waf
        auth_matched = pb_auth is not None and pb_auth == target_auth

        # Require technology overlap whenever target technologies are provided,
        # or at least one explicit WAF/auth match when technologies are omitted.
        if target_techs:
            if not matched_techs:
                continue
        elif not (waf_matched or auth_matched):
            continue

        exact_stack = bool(pb_techs) and pb_techs.issubset(target_techs)
        specificity_score = (
            len(matched_techs) * 4
            + (2 if exact_stack else 0)
            + (3 if waf_matched else 0)
            + (3 if auth_matched else 0)
        )
        content = _parse_json_dict(row["content_json"]) or {}
        entry = {
            "playbook_id": row["id"],
            "playbook_kind": row["playbook_kind"],
            "title": row["title"],
            "tech_stack": row["tech_stack"],
            "waf_type": pb_waf,
            "auth_arch": pb_auth,
            "specificity_score": specificity_score,
            "matched_on": {
                "technologies": matched_techs,
                "waf_type": waf_matched,
                "auth_arch": auth_matched,
            },
            "content": content,
            "skill_mount": {
                "skill_name": f"playbook:{row['id']}",
                "kind": row["playbook_kind"],
                "title": row["title"],
                "instructions": content,
            },
        }
        ranked.append(
            (
                (specificity_score, len(matched_techs), int(waf_matched) + int(auth_matched), row["id"]),
                entry,
            )
        )

    ranked.sort(key=lambda item: (-item[0][0], -item[0][1], -item[0][2], item[0][3]))
    return [item[1] for item in ranked[:effective_limit]]


def _assert_project_in_realm_scope(
    conn,
    *,
    namespace: str,
    realm_id: str,
    project_id: str,
) -> None:
    proj_row = (
        conn.execute(
            select(PROJECTS.c.id, PROJECTS.c.namespace).where(
                PROJECTS.c.id == project_id
            )
        )
        .mappings()
        .one_or_none()
    )
    if proj_row is None:
        raise ResourceMissing(f"project not found: {project_id}")
    if proj_row["namespace"] != namespace:
        raise PermissionDenied(
            f"project {project_id} is outside tenant namespace {namespace!r}"
        )
    inv_row = (
        conn.execute(
            select(INV_PROJECTS.c.project_id, INV_PROJECTS.c.asset_realm).where(
                INV_PROJECTS.c.project_id == project_id
            )
        )
        .mappings()
        .one_or_none()
    )
    if inv_row is None or inv_row["asset_realm"] != realm_id:
        raise PermissionDenied(
            f"project {project_id} is outside authorized asset realm {realm_id!r}"
        )


def _sanitized_measurements(attributes: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(attributes, Mapping):
        return {}
    out: dict[str, Any] = {}
    for field in ALLOWED_SAFE_MEASUREMENT_FIELDS:
        if attributes.get(field) is not None:
            val = attributes[field]
            out[field] = _sanitize_text(val) if isinstance(val, str) else val
    if isinstance(attributes.get("technologies"), list):
        out["technologies"] = sorted(
            {
                _sanitize_text(str(item).strip().lower())[:120]
                for item in attributes["technologies"][:16]
                if isinstance(item, str) and item.strip()
            }
        )
    if isinstance(attributes.get("parameters"), list):
        params = [
            {"name": str(item["name"]), "location": str(item["location"])}
            for item in attributes["parameters"][:32]
            if isinstance(item, Mapping) and item.get("name") and item.get("location")
        ]
        params.sort(key=lambda p: (p["location"], p["name"]))
        out["parameters"] = params
    return out


def _load_project_realm_assets(
    conn,
    *,
    namespace: str,
    realm_id: str,
    project_id: str,
) -> dict[str, dict[str, Any]]:
    rows = list(
        conn.execute(
            select(
                ASSETS.c.id.label("asset_id"),
                ASSETS.c.kind,
                ASSETS.c.label,
                ASSETS.c.identity_digest,
                MEMBERS.c.role,
                MEMBERS.c.scope_status,
            )
            .select_from(MEMBERS)
            .join(
                ASSETS,
                and_(
                    ASSETS.c.id == MEMBERS.c.asset_id,
                    ASSETS.c.namespace == namespace,
                    ASSETS.c.realm_id == realm_id,
                ),
            )
            .where(MEMBERS.c.project_id == project_id)
        ).mappings()
    )
    asset_ids = [row["asset_id"] for row in rows]
    latest_obs: dict[str, dict[str, Any]] = {}
    for start in range(0, len(asset_ids), _IN_CHUNK_SIZE):
        chunk = asset_ids[start : start + _IN_CHUNK_SIZE]
        latest_pk = (
            select(
                OBS.c.asset_id.label("asset_id"),
                func.max(OBS.c.pk_id).label("max_pk_id"),
            )
            .where(
                OBS.c.project_id == project_id,
                OBS.c.asset_id.in_(chunk),
            )
            .group_by(OBS.c.asset_id)
            .subquery()
        )
        obs_rows = conn.execute(
            select(OBS.c.asset_id, OBS.c.attributes_json).join(
                latest_pk, OBS.c.pk_id == latest_pk.c.max_pk_id
            )
        ).mappings()
        for obs in obs_rows:
            latest_obs[obs["asset_id"]] = _sanitized_measurements(
                _parse_json_dict(obs["attributes_json"])
            )

    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        aid = row["asset_id"]
        result[aid] = {
            "asset_id": aid,
            "kind": row["kind"],
            "label": _sanitize_text(row["label"] or ""),
            "identity_digest": row["identity_digest"],
            "role": row["role"],
            "scope_status": row["scope_status"],
            "measurements": latest_obs.get(aid, {}),
        }
    return result


def cross_project_asset_diff(
    conn,
    namespace: str,
    realm_id: str,
    *,
    current_project_id: str,
    previous_project_id: str,
) -> dict[str, Any]:
    """Compute added, removed, and changed assets strictly within ``(namespace, realm_id)``.

    Enforces tenant isolation (both projects must belong to ``namespace``) and
    shared-realm authorization scope (both projects must share ``realm_id``).
    """
    ns = _require_namespace(namespace)
    if not isinstance(realm_id, str) or not realm_id.strip():
        raise InvalidInput("realm_id must be a non-empty string")
    realm = realm_id.strip()
    if not current_project_id or not previous_project_id:
        raise InvalidInput("current_project_id and previous_project_id are required")
    curr_pid = _require_ascii_id(current_project_id, "current_project_id")
    prev_pid = _require_ascii_id(previous_project_id, "previous_project_id")
    if curr_pid == prev_pid:
        raise InvalidInput("current_project_id and previous_project_id must be distinct")

    _assert_project_in_realm_scope(
        conn, namespace=ns, realm_id=realm, project_id=curr_pid
    )
    _assert_project_in_realm_scope(
        conn, namespace=ns, realm_id=realm, project_id=prev_pid
    )

    current_assets = _load_project_realm_assets(
        conn, namespace=ns, realm_id=realm, project_id=curr_pid
    )
    previous_assets = _load_project_realm_assets(
        conn, namespace=ns, realm_id=realm, project_id=prev_pid
    )

    current_ids = set(current_assets)
    previous_ids = set(previous_assets)

    added = [current_assets[aid] for aid in sorted(current_ids - previous_ids)]
    removed = [previous_assets[aid] for aid in sorted(previous_ids - current_ids)]
    changed: list[dict[str, Any]] = []
    unchanged_count = 0

    for aid in sorted(current_ids & previous_ids):
        prev = previous_assets[aid]
        curr = current_assets[aid]
        diffs: dict[str, dict[str, Any]] = {}
        for field in ("label", "role", "scope_status", "identity_digest", "measurements"):
            if prev[field] != curr[field]:
                diffs[field] = {"previous": prev[field], "current": curr[field]}
        if diffs:
            changed.append(
                {
                    "asset_id": aid,
                    "kind": curr["kind"],
                    "label": curr["label"],
                    "changes": diffs,
                }
            )
        else:
            unchanged_count += 1

    return {
        "namespace": ns,
        "realm_id": realm,
        "current_project_id": current_project_id,
        "previous_project_id": previous_project_id,
        "summary": {
            "current_total": len(current_assets),
            "previous_total": len(previous_assets),
            "added_count": len(added),
            "removed_count": len(removed),
            "changed_count": len(changed),
            "unchanged_count": unchanged_count,
        },
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def generate_retest_template(
    conn,
    namespace: str,
    *,
    finding: Mapping[str, Any],
    outcome_retest_status: str,
    tech_stack: str | Sequence[str],
    waf_type: str | None = None,
    auth_arch: str | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    """Generate a sanitized targeted regression retest template for a remediated finding.

    Strips concrete hostnames, credentials, cookies, tokens, internal IPs,
    emails, and project IDs, then passes the resulting template through
    ``propose_playbook`` (with ``playbook_kind="retest_template"``) so it must
    still satisfy provenance, redaction, and Shadow evaluation gates.
    """
    ns = _require_namespace(namespace)
    if not isinstance(finding, Mapping):
        raise InvalidInput("finding must be a mapping")
    status_norm = (outcome_retest_status or "").strip().lower()
    if status_norm not in REMEDIATED_RETEST_STATUSES:
        raise InvalidInput(
            f"regression retest template requires a remediated status "
            f"({sorted(REMEDIATED_RETEST_STATUSES)}), got {outcome_retest_status!r}"
        )

    threat_class = _sanitize_text(str(finding.get("threat_class") or "generic")).strip()
    raw_title = _sanitize_text(str(finding.get("title") or f"{threat_class} regression check")).strip()
    template_title = f"Retest Template: {raw_title}"[:200]

    raw_endpoint = str(
        finding.get("endpoint_template")
        or finding.get("url_template")
        or finding.get("url")
        or "/"
    )
    endpoint_template = _generalize_endpoint_template(raw_endpoint)
    http_method = str(finding.get("method") or "GET").strip().upper()[:16]

    raw_params = finding.get("parameters") or finding.get("parameter_names") or []
    sanitized_params: list[str] = []
    for param in raw_params:
        if isinstance(param, Mapping) and param.get("name"):
            sanitized_params.append(_sanitize_text(str(param["name"])).strip())
        elif isinstance(param, str) and param.strip():
            sanitized_params.append(_sanitize_text(param).strip())

    raw_steps = finding.get("reproduction_steps") or finding.get("check_steps") or []
    if isinstance(raw_steps, str):
        raw_steps = [raw_steps]
    sanitized_steps = [
        _sanitize_text(str(step)).strip()
        for step in raw_steps
        if isinstance(step, str) and step.strip()
    ]
    if not sanitized_steps:
        sanitized_steps = [
            f"Replay {http_method} {endpoint_template} with target-role control and verify remediation holds."
        ]

    expected_safe = _sanitize_text(
        str(
            finding.get("expected_safe_behavior")
            or "Server enforces authorization/validation and rejects exploit payload."
        )
    ).strip()

    cwe_ids = [
        str(cwe).strip()
        for cwe in (finding.get("cwe_ids") or [])
        if isinstance(cwe, str) and cwe.strip()
    ]

    content: dict[str, Any] = {
        "template_type": "targeted_regression_retest",
        "threat_class": threat_class,
        "cwe_ids": cwe_ids,
        "http_method": http_method,
        "endpoint_template": endpoint_template,
        "parameters": sanitized_params,
        "check_steps": sanitized_steps,
        "expected_safe_behavior": expected_safe,
        "credential_handling": "Use runtime identity injector (<ACCOUNT_A_TOKEN> / <ACCOUNT_B_TOKEN>); never hardcode secrets.",
    }
    provenance: dict[str, Any] = {
        "skeptic_verified": finding.get("skeptic_verified") is True,
        "human_confirmed": finding.get("human_confirmed") is True,
        "origin": "remediated_finding_retest",
        "retest_status": status_norm,
        "threat_class": threat_class,
        "cwe_ids": cwe_ids,
    }

    if persist and conn is not None:
        return propose_playbook(
            conn,
            ns,
            playbook_kind="retest_template",
            tech_stack=tech_stack,
            waf_type=waf_type,
            auth_arch=auth_arch,
            title=template_title,
            content=content,
            provenance=provenance,
        )

    # Dry-run mode still enforces provenance and zero-PII redaction gates.
    if provenance["skeptic_verified"] is not True or provenance["human_confirmed"] is not True:
        raise InvalidInput(
            "retest template rejected: finding must be skeptic_verified=True and human_confirmed=True"
        )
    assert_sanitized_playbook(title=template_title, content=content, provenance=provenance)
    return {
        "playbook_kind": "retest_template",
        "namespace": ns,
        "tech_stack": _normalize_tech_stack(tech_stack),
        "waf_type": _normalize_optional_tag(waf_type, field="waf_type", max_len=64),
        "auth_arch": _normalize_optional_tag(auth_arch, field="auth_arch", max_len=64),
        "title": template_title,
        "status": "candidate",
        "provenance": provenance,
        "content": content,
    }
