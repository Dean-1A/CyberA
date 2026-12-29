"""Tier-1 specialist executor role classification, context slicing, and prompt addons.

Each Execute Step is assigned a specialist role so the executor receives a
focused, low-noise structured context slice rather than an unfiltered dump of
all project state. In particular, ``skeptic_verifier`` enforces strict
zero-history isolation so adversarial verification evaluates only the Finding
claim, reproduction evidence (PoC), baseline traffic, and authorization scope.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

EXECUTOR_ROLES: tuple[str, ...] = (
    "recon_unpacker",
    "authz_logic",
    "injection_protocol",
    "chain_exploiter",
    "skeptic_verifier",
    "general",
)

_SENSITIVE_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "x-api-key",
        "x-auth-token",
        "session_id",
        "sessionid",
        "csrf",
        "xsrf",
        "credential",
        "credentials",
        "private_key",
    }
)

_REASONING_HISTORY_KEYS: frozenset[str] = frozenset(
    {
        "reasoning",
        "reasoning_history",
        "execute_history",
        "prior_execute_history",
        "prior_steps",
        "step_history",
        "chain_of_thought",
        "thought_process",
        "thoughts",
        "scratchpad",
        "agent_notes",
        "executor_notes",
        "attempt_log",
        "conversation_history",
        "transcript",
    }
)

# Priority order when scores tie: more specialized roles win.
_ROLE_TIE_PRIORITY: dict[str, int] = {
    "skeptic_verifier": 5,
    "chain_exploiter": 4,
    "authz_logic": 3,
    "injection_protocol": 2,
    "recon_unpacker": 1,
    "general": 0,
}

# Weighted keyword patterns per specialist role (bilingual EN + ZH).
_ROLE_KEYWORDS: dict[str, tuple[tuple[str, int], ...]] = {
    "skeptic_verifier": (
        ("skeptic", 4),
        ("adversarial verify", 4),
        ("re-verify", 3),
        ("reverify", 3),
        ("disprove", 4),
        ("falsify", 4),
        ("false positive", 4),
        ("verify finding", 4),
        ("confirm finding", 3),
        ("reproduce finding", 3),
        ("independent verification", 4),
        ("对抗复现", 4),
        ("证伪", 4),
        ("误报", 4),
        ("复核", 3),
        ("漏洞验证", 3),
    ),
    "chain_exploiter": (
        ("attack chain", 4),
        ("chain primitive", 4),
        ("combine primitive", 4),
        ("multi-stage", 3),
        ("multistage", 3),
        ("privilege escalation chain", 4),
        ("pivot", 3),
        ("lateral", 3),
        ("escalat", 2),
        ("post-auth chain", 3),
        ("primitive", 2),
        ("攻击链", 4),
        ("原语串联", 4),
        ("组合利用", 4),
        ("链式", 3),
        ("横向移动", 3),
    ),
    "authz_logic": (
        ("idor", 4),
        ("bola", 4),
        ("bfla", 4),
        ("broken object", 4),
        ("access control", 3),
        ("authorization", 3),
        ("authz", 4),
        ("multi-identity", 4),
        ("account a", 3),
        ("account b", 3),
        ("horizontal", 3),
        ("vertical", 3),
        ("privilege", 2),
        ("tenant", 2),
        ("business logic", 3),
        ("workflow", 2),
        ("race condition", 3),
        ("differential", 2),
        ("越权", 4),
        ("水平越权", 4),
        ("垂直越权", 4),
        ("权限", 3),
        ("鉴权", 3),
        ("多账号", 3),
        ("账号a", 3),
        ("账号b", 3),
        ("业务逻辑", 3),
    ),
    "injection_protocol": (
        ("sqli", 4),
        ("sql injection", 4),
        ("xss", 3),
        ("ssti", 4),
        ("ssrf", 4),
        ("xxe", 4),
        ("rce", 3),
        ("command injection", 4),
        ("deserializ", 4),
        ("path traversal", 3),
        ("prototype pollution", 4),
        ("request smuggling", 4),
        ("graphql", 3),
        ("grpc", 3),
        ("websocket", 3),
        ("signing harness", 4),
        ("signature", 3),
        ("harness", 3),
        ("parameter", 2),
        ("protocol", 2),
        ("crypto", 2),
        ("注入", 4),
        ("模板注入", 4),
        ("反序列化", 4),
        ("签名", 3),
        ("加解密", 3),
        ("协议", 2),
        ("目录穿越", 3),
    ),
    "recon_unpacker": (
        ("recon", 3),
        ("unpack", 4),
        ("sourcemap", 4),
        ("source map", 4),
        ("webpack", 4),
        ("vite bundle", 4),
        ("js bundle", 4),
        ("javascript", 2),
        ("static harvest", 4),
        ("endpoint discovery", 4),
        ("route discovery", 3),
        ("enumerate", 2),
        ("fingerprint", 3),
        ("liveness", 3),
        ("swagger", 3),
        ("openapi", 3),
        ("sitemap", 3),
        ("deobfuscat", 4),
        ("侦察", 3),
        ("解包", 4),
        ("前端", 3),
        ("路由", 3),
        ("接口发现", 4),
        ("资产梳理", 3),
        ("静态提取", 4),
    ),
}


def _normalize_role(role: str | None) -> str | None:
    if not isinstance(role, str):
        return None
    normalized = role.strip().lower()
    return normalized if normalized in EXECUTOR_ROLES else None


def classify_role(
    step_description: str,
    *,
    title: str | None = None,
    requested_role: str | None = None,
) -> str:
    """Classify an Execute Step into the best-fit Tier-1 specialist role.

    An explicit valid ``requested_role`` always takes precedence. Otherwise,
    weighted keyword heuristics inspect ``title`` (weighted 1.5x) and
    ``step_description``, falling back to ``"general"``.
    """
    explicit = _normalize_role(requested_role)
    if explicit is not None:
        return explicit

    title_text = (title or "").strip().lower()
    desc_text = (step_description or "").strip().lower()
    if not title_text and not desc_text:
        return "general"

    scores: dict[str, float] = {role: 0.0 for role in EXECUTOR_ROLES}
    for role, patterns in _ROLE_KEYWORDS.items():
        score = 0.0
        for token, weight in patterns:
            if title_text and _token_present(token, title_text):
                score += weight * 1.5
            if desc_text and _token_present(token, desc_text):
                score += weight
        scores[role] = score

    best_role = "general"
    best_score = 0.0
    for role, score in scores.items():
        if score <= 0:
            continue
        if score > best_score or (
            score == best_score
            and _ROLE_TIE_PRIORITY[role] > _ROLE_TIE_PRIORITY[best_role]
        ):
            best_role = role
            best_score = score
    return best_role


def _token_present(token: str, text: str) -> bool:
    if token.isascii() and token.isalpha() and len(token) <= 4:
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", text))
    return token in text


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_KEY_TOKENS:
        return True
    return any(
        marker in lowered
        for marker in ("cookie", "authorization", "password", "secret", "token", "api_key")
    )


def _redact_value(value: Any, *, strip_reasoning: bool = False) -> Any:
    """Recursively redact credential-like fields and optionally strip reasoning traces."""
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            lowered = key.strip().lower()
            if strip_reasoning and lowered in _REASONING_HISTORY_KEYS:
                continue
            if _is_sensitive_key(key):
                cleaned[key] = "[REDACTED]"
            else:
                cleaned[key] = _redact_value(item, strip_reasoning=strip_reasoning)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, strip_reasoning=strip_reasoning) for item in value]
    return value


def _extract_param_tree(sample: Mapping[str, Any]) -> dict[str, Any]:
    """Build a compact parameter tree (query, json/body keys, custom headers) for one sample."""
    url = str(sample.get("url") or "")
    method = str(sample.get("method") or "GET").upper()
    query_params: dict[str, list[str]] = {}
    if url:
        parsed = urlsplit(url)
        for key, vals in parse_qs(parsed.query, keep_blank_values=True).items():
            query_params[key] = ["[REDACTED]" if _is_sensitive_key(key) else v for v in vals[:3]]

    body_keys: list[str] = []
    raw_body = sample.get("request_json") or sample.get("body_json") or sample.get("params")
    if isinstance(raw_body, Mapping):
        body_keys = sorted(_flatten_keys(raw_body))

    headers = sample.get("request_headers") or sample.get("headers") or {}
    safe_headers = (
        {
            str(k): ("[REDACTED]" if _is_sensitive_key(str(k)) else str(v))
            for k, v in headers.items()
        }
        if isinstance(headers, Mapping)
        else {}
    )
    return {
        "traffic_id": sample.get("traffic_id") or sample.get("id"),
        "method": method,
        "url": url,
        "status": sample.get("status") or sample.get("http_status"),
        "query_params": query_params,
        "body_param_paths": body_keys,
        "headers": safe_headers,
    }


def _flatten_keys(obj: Any, prefix: str = "") -> set[str]:
    paths: set[str] = set()
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            paths.add(path)
            paths.update(_flatten_keys(v, path))
    elif isinstance(obj, list) and obj:
        list_prefix = f"{prefix}[]" if prefix else "[]"
        paths.update(_flatten_keys(obj[0], list_prefix))
    return paths


def _build_multi_identity_matrix(
    traffic_samples: Iterable[Any],
    response_matrix: Iterable[Any],
) -> list[dict[str, Any]]:
    if response_matrix:
        return [_redact_value(item) for item in response_matrix]

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in traffic_samples:
        if not isinstance(raw, Mapping):
            continue
        method = str(raw.get("method") or "GET").upper()
        url = str(raw.get("url") or "")
        key = (method, url)
        entry = grouped.setdefault(
            key, {"method": method, "url": url, "identities": {}}
        )
        identity = str(
            raw.get("identity") or raw.get("account") or raw.get("account_slot") or "unknown"
        )
        entry["identities"][identity] = {
            "status": raw.get("status") or raw.get("http_status"),
            "length": raw.get("response_bytes") or raw.get("content_length"),
            "traffic_id": raw.get("traffic_id") or raw.get("id"),
            "summary": raw.get("summary"),
        }
    return list(grouped.values())


def _infer_chain_opportunities(
    primitives: list[dict[str, Any]],
    hypotheses: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    opportunities: list[dict[str, Any]] = []
    active = [
        p
        for p in primitives
        if isinstance(p, Mapping)
        and str(p.get("status") or "active").lower() not in {"superseded", "invalidated"}
    ]
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for prim in active:
        kind = str(prim.get("kind") or "unknown").lower()
        by_kind.setdefault(kind, []).append(dict(prim))

    # Pair distinct active primitive categories as candidate cross-stage chains.
    kinds = sorted(by_kind)
    for idx, src_kind in enumerate(kinds):
        for dst_kind in kinds[idx + 1 :]:
            opportunities.append(
                {
                    "source_kind": src_kind,
                    "target_kind": dst_kind,
                    "source_ids": [p.get("id") for p in by_kind[src_kind][:5]],
                    "target_ids": [p.get("id") for p in by_kind[dst_kind][:5]],
                }
            )
    for hyp in hypotheses:
        if isinstance(hyp, Mapping) and (hyp.get("primitive_ids") or hyp.get("primitive_ids_json")):
            opportunities.append(
                {
                    "hypothesis_id": hyp.get("id"),
                    "title": hyp.get("title"),
                    "primitive_ids": list(
                        hyp.get("primitive_ids") or hyp.get("primitive_ids_json") or ()
                    ),
                }
            )
    return opportunities


def build_role_context_slice(
    role: str,
    *,
    assets: Iterable[Any] = (),
    traffic_samples: Iterable[Any] = (),
    object_pool: Iterable[Any] = (),
    harnesses: Iterable[Any] = (),
    primitives: Iterable[Any] = (),
    hypotheses: Iterable[Any] = (),
    finding_claim: Any = None,
    poc: Any = None,
    authorization_scope: Any = None,
    prior_execute_history: Iterable[Any] = (),  # Intentionally discarded for skeptic_verifier.
    identity_sites: Iterable[Any] = (),
    response_matrix: Iterable[Any] = (),
) -> dict[str, Any]:
    """Produce a focused, low-noise, credential-redacted context slice for a Tier-1 role.

    Security & isolation invariants:
    - Sensitive credential fields (cookies, tokens, Authorization headers, passwords)
      are always redacted.
    - ``skeptic_verifier`` strictly isolates verification from prior Execute reasoning:
      it receives ONLY the Finding claim, PoC, baseline traffic, and authorization scope,
      with ZERO prior Execute reasoning history or scratchpad leakage.
    """
    resolved_role = _normalize_role(role) or "general"

    asset_list = [_redact_value(a) for a in assets]
    traffic_list = [_redact_value(t) for t in traffic_samples]
    pool_list = [_redact_value(o) for o in object_pool]
    harness_list = [_redact_value(h) for h in harnesses]
    primitive_list = [_redact_value(p) for p in primitives]
    hypothesis_list = [_redact_value(h) for h in hypotheses]

    if resolved_role == "skeptic_verifier":
        # Explicitly ignore prior_execute_history and strip all reasoning fields.
        _ = prior_execute_history
        clean_claim = _redact_value(finding_claim, strip_reasoning=True)
        clean_poc = _redact_value(poc, strip_reasoning=True)

        # Fallback: if caller passed a finding dict inside hypotheses without finding_claim,
        # extract ONLY claim/PoC fields and never copy reasoning fields.
        if clean_claim is None and hypotheses:
            for item in hypotheses:
                if isinstance(item, Mapping) and (
                    "claim" in item or "finding_claim" in item or "title" in item
                ):
                    clean_claim = _redact_value(
                        {
                            k: item[k]
                            for k in ("id", "title", "claim", "finding_claim", "severity", "summary", "target")
                            if k in item
                        },
                        strip_reasoning=True,
                    )
                    if clean_poc is None and "poc" in item:
                        clean_poc = _redact_value(item["poc"], strip_reasoning=True)
                    break

        clean_baseline = [
            _redact_value(item, strip_reasoning=True)
            for item in traffic_samples
            if not isinstance(item, Mapping)
            or str(item.get("evidence_role") or item.get("kind") or "baseline").lower()
            in {"baseline", "evidence", "repro", "poc", "target"}
        ]

        if authorization_scope is not None:
            clean_scope = _redact_value(authorization_scope, strip_reasoning=True)
        else:
            clean_scope = [
                _redact_value(
                    {
                        k: a[k]
                        for k in ("id", "kind", "label", "scope_status")
                        if k in a
                    },
                    strip_reasoning=True,
                )
                for a in assets
                if isinstance(a, Mapping)
                and a.get("scope_status", "in_scope") == "in_scope"
            ]

        return {
            "role": "skeptic_verifier",
            "isolated_history": True,
            "included_sections": [
                "finding_claim",
                "poc",
                "baseline_traffic",
                "authorization_scope",
            ],
            "excluded_sections": [
                "prior_execute_history",
                "primitives",
                "object_pool",
                "harnesses",
                "hypotheses",
            ],
            "finding_claim": clean_claim,
            "poc": clean_poc,
            "baseline_traffic": clean_baseline,
            "authorization_scope": clean_scope,
        }

    if resolved_role == "authz_logic":
        account_sites = [_redact_value(s) for s in identity_sites]
        if not account_sites:
            account_sites = [
                a
                for a in asset_list
                if isinstance(a, Mapping)
                and str(a.get("kind") or "").lower() in {"web_origin", "endpoint", "api"}
            ]
        return {
            "role": "authz_logic",
            "included_sections": [
                "multi_identity_matrix",
                "domain_object_pool",
                "account_sites",
                "hypotheses",
            ],
            "excluded_sections": ["prior_execute_history", "harnesses"],
            "multi_identity_matrix": _build_multi_identity_matrix(
                traffic_list, response_matrix
            ),
            "domain_object_pool": pool_list,
            "account_sites": account_sites,
            "hypotheses": hypothesis_list,
        }

    if resolved_role == "injection_protocol":
        param_trees = [
            _extract_param_tree(item)
            for item in traffic_list
            if isinstance(item, Mapping)
        ]
        return {
            "role": "injection_protocol",
            "included_sections": [
                "parameter_trees",
                "signing_harnesses",
                "target_assets",
                "hypotheses",
            ],
            "excluded_sections": ["prior_execute_history", "object_pool"],
            "parameter_trees": param_trees,
            "signing_harnesses": harness_list,
            "target_assets": asset_list,
            "hypotheses": hypothesis_list,
        }

    if resolved_role == "chain_exploiter":
        hot_primitives = [
            p
            for p in primitive_list
            if not isinstance(p, Mapping)
            or str(p.get("status") or "active").lower() not in {"superseded", "invalidated"}
        ]
        prim_asset_ids = {
            p.get("asset_id")
            for p in hot_primitives
            if isinstance(p, Mapping) and p.get("asset_id")
        }
        relevant_assets = (
            [
                a
                for a in asset_list
                if isinstance(a, Mapping) and a.get("id") in prim_asset_ids
            ]
            if prim_asset_ids
            else asset_list[:20]
        )
        return {
            "role": "chain_exploiter",
            "included_sections": [
                "hot_primitives",
                "chain_opportunities",
                "harnesses",
                "hypotheses",
                "relevant_assets",
            ],
            "excluded_sections": ["prior_execute_history", "raw_traffic_samples"],
            "hot_primitives": hot_primitives,
            "chain_opportunities": _infer_chain_opportunities(
                hot_primitives, hypothesis_list
            ),
            "harnesses": harness_list,
            "hypotheses": hypothesis_list,
            "relevant_assets": relevant_assets,
        }

    if resolved_role == "recon_unpacker":
        return {
            "role": "recon_unpacker",
            "included_sections": ["assets", "traffic_samples", "harnesses"],
            "excluded_sections": ["prior_execute_history", "primitives", "object_pool"],
            "assets": asset_list,
            "traffic_samples": traffic_list,
            "harnesses": [
                h
                for h in harness_list
                if not isinstance(h, Mapping)
                or str(h.get("harness_kind") or "").lower()
                in {"", "unpack", "deobfuscate", "parser", "recon", "decoder"}
            ],
        }

    # "general"
    return {
        "role": "general",
        "included_sections": [
            "assets",
            "traffic_samples",
            "object_pool",
            "harnesses",
            "primitives",
            "hypotheses",
        ],
        "excluded_sections": ["prior_execute_history"],
        "assets": asset_list[:30],
        "traffic_samples": traffic_list[:20],
        "object_pool": pool_list[:30],
        "harnesses": harness_list[:10],
        "primitives": primitive_list[:20],
        "hypotheses": hypothesis_list[:20],
    }


_ROLE_PROMPT_ADDONS: dict[str, str] = {
    "recon_unpacker": (
        "[Specialist Role: Recon & Unpacker] Focus strictly on in-scope asset discovery, "
        "client-side bundle/sourcemap route extraction, API schema inventory, and technology "
        "fingerprinting. Deduplicate endpoints, record normalized observations, and avoid "
        "redundant probing on dead upstreams."
    ),
    "authz_logic": (
        "[Specialist Role: Authorization & Business Logic] Focus on access-control matrices "
        "across configured test identities (Account A, Account B, unauthenticated) and "
        "state-machine/workflow invariants. Prefer read-only differential checks first, "
        "verify actual cross-account object exposure (ignoring HTTP 200 soft-denies), and "
        "preserve test account session integrity."
    ),
    "injection_protocol": (
        "[Specialist Role: Injection & Protocol Analysis] Focus on structured input-handling "
        "boundaries, serialization/protocol parsers, and request-signing invariants using "
        "registered project harnesses. Validate parameter validation behavior systematically "
        "within declared scope and record reproducible, minimal evidence."
    ),
    "chain_exploiter": (
        "[Specialist Role: Multi-Stage Chain Analyst] Focus on evaluating how already-verified "
        "primitives interact across trust boundaries to assess true composite impact. Validate "
        "preconditions rigorously, stay strictly within authorization scope, and document "
        "each causal link with recorded traffic evidence."
    ),
    "skeptic_verifier": (
        "[Specialist Role: Skeptic Verifier — Zero-History Isolation] Treat the submitted "
        "Finding claim as unproven until independently reproduced against the baseline and "
        "authorization scope. Actively test for false positives (HTTP 200 soft-denies, "
        "own-account data reflection, caching artifacts, or out-of-scope targets), record "
        "fresh reproducible evidence, and call submit_skeptic_verdict ('confirmed' or "
        "'rejected' with concrete rejection_reason) before concluding."
    ),
    "general": (
        "[Specialist Role: General Investigator] Execute the assigned step methodically "
        "within declared scope, prioritize high-signal evidence over broad scanning, and "
        "record concise, verifiable facts linked to observed assets and traffic."
    ),
}


def role_prompt_addon(role: str) -> str:
    """Return concise specialist tactical instructions for the given Tier-1 role."""
    resolved = _normalize_role(role) or "general"
    return _ROLE_PROMPT_ADDONS[resolved]
