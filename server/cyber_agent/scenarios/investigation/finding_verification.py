"""Rules that decide how far a Finding's evidence goes, shared by
``report_finding`` (findings.record) and ``bind_finding_traffic``.

Quotes must appear verbatim (whitespace-folded) in the cited Fact evidence or
the recorded response (headers plus safely decoded body); a verified claim
needs the scenario's minimum PoE level, matched quotes of a minimum length and,
with traffic, a proof or verification exchange. Raising a Finding never lowers
anything it already has. A leaf module: nothing here imports findings.
"""

import json
import re
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from sqlalchemy import select, update

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import traffic
from cyber_agent.security.models import VERIFIED_MIN_POE

VERIFIED_MIN_QUOTE_CHARS = 8
MAX_DECODED_TRAFFIC_BYTES = 4 * 1024 * 1024

_HTTP_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", re.IGNORECASE)

_IDOR_KINDS = frozenset(
    {
        "idor",
        "bola",
        "bfla",
        "broken_access_control",
        "authorization",
        "horizontal_privilege_escalation",
        "vertical_privilege_escalation",
        "access_control",
    }
)
_IDOR_CWES = frozenset({"CWE-639", "CWE-284", "CWE-285", "CWE-862", "CWE-863"})

_FORGED_CREDENTIAL_KINDS = frozenset(
    {
        "forged_credential",
        "privilege_escalation",
        "jwt_forgery",
        "token_forgery",
        "session_forgery",
        "auth_bypass",
        "credential_forgery",
    }
)
_OOB_BLIND_KINDS = frozenset(
    {
        "oob_blind",
        "blind_ssrf",
        "blind_xxe",
        "blind_rce",
        "async_ssti",
        "blind_ssti",
        "blind_xss",
        "oob",
    }
)
_DATA_EXPOSURE_KINDS = frozenset(
    {
        "data_exposure",
        "sensitive_data_exposure",
        "mass_data_exposure",
        "bulk_data_exposure",
        "data_leak",
        "information_disclosure",
    }
)

_SOFT_DENY_CODES = frozenset({401, 403, 404, 4001, 4003, 40100, 40300, 40301, 10001})
_SOFT_DENY_PATTERNS = (
    re.compile(r"\baccess\s+denied\b", re.IGNORECASE),
    re.compile(r"\bpermission\s+denied\b", re.IGNORECASE),
    re.compile(r"\bnot\s+authorized\b", re.IGNORECASE),
    re.compile(r"\bunauthorized\b", re.IGNORECASE),
    re.compile(r"\bforbidden\b", re.IGNORECASE),
    re.compile(r"\binsufficient\s+permissions?\b", re.IGNORECASE),
    re.compile(r"\bno\s+permission\b", re.IGNORECASE),
    re.compile(r"\blogin\s+required\b", re.IGNORECASE),
    re.compile(r"\bauthentication\s+required\b", re.IGNORECASE),
    re.compile(r"\binvalid\s+(?:token|session|credential)s?\b", re.IGNORECASE),
    re.compile(r"\bsession\s+expired\b", re.IGNORECASE),
    re.compile(r"(?:无权限|权限不足|没有权限|拒绝访问|未授权|请先登录|禁止访问|无权访问|无权查看)"),
)
_CREDENTIAL_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-auth-token",
        "x-access-token",
        "x-api-key",
        "api-key",
        "x-session-token",
        "x-token",
    }
)
_VOLATILE_JSON_KEYS = frozenset(
    {
        "timestamp",
        "ts",
        "time",
        "server_time",
        "servertime",
        "date",
        "request_id",
        "requestid",
        "trace_id",
        "traceid",
        "correlation_id",
        "correlationid",
        "nonce",
        "req_id",
        "reqid",
    }
)
_EXPORT_CLAIM_VERB_RE = re.compile(
    r"(?:exported|exfiltrated|dumped|extracted|downloaded|leaked|retrieved|导出|拖库|窃取|获取了?)\s*"
    r"([0-9][0-9,]{1,12})",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CausalContractResult:
    """Structured outcome of evaluating a Finding against causal control contracts."""

    passed: bool
    contract_kind: str
    violations: list[str] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalized(text):
    return " ".join(text.split())


def _content_encodings(resp_head: str) -> list[str]:
    encodings = []
    for line in resp_head.splitlines()[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "content-encoding":
            for token in value.split(","):
                item = token.strip().lower()
                if item and item != "identity":
                    encodings.append(item)
    return encodings


def _decompress_bounded(raw: bytes, wbits: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = decomp.decompress(raw, MAX_DECODED_TRAFFIC_BYTES + 1)
    if len(out) <= MAX_DECODED_TRAFFIC_BYTES:
        out += decomp.flush(MAX_DECODED_TRAFFIC_BYTES + 1 - len(out))
    if len(out) > MAX_DECODED_TRAFFIC_BYTES or decomp.unconsumed_tail:
        raise ValueError("decoded_body_too_large")
    return out


def _decode_traffic_body(resp_head: str, raw: bytes) -> tuple[bytes, str | None]:
    """Decode single-layer gzip/deflate when raw bytes are still compressed.

    mitmproxy usually stores decoded bytes while preserving the original
    Content-Encoding header, so already-decoded UTF-8 payloads pass straight
    through without double-decoding. Unsupported stacked/compressed binaries
    fail closed so S1 never matches compressed garbage.
    """
    if not raw:
        return b"", None
    encodings = _content_encodings(resp_head)
    if not encodings:
        return raw, None
    if len(encodings) == 1 and encodings[0] in {"gzip", "x-gzip"}:
        if raw.startswith(b"\x1f\x8b"):
            try:
                return _decompress_bounded(raw, 16 + zlib.MAX_WBITS), None
            except (zlib.error, ValueError):
                return b"", "gzip_decode_failed"
        return raw, None
    if len(encodings) == 1 and encodings[0] == "deflate":
        try:
            raw.decode("utf-8")
            return raw, None
        except UnicodeDecodeError:
            pass
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return _decompress_bounded(raw, wbits), None
            except (zlib.error, ValueError):
                continue
        return b"", "deflate_decode_failed"
    try:
        raw.decode("utf-8")
        return raw, None
    except UnicodeDecodeError:
        return b"", f"unsupported_encoding:{','.join(encodings)}"


def check_quotes(project_id, quotes, facts, exchanges):
    """Mark each quote matched when it appears verbatim (whitespace-folded) in its
    cited source: the Fact evidence text, or the recorded traffic response
    (headers + safely decoded gzip/deflate body).

    Exchanges read here are kept in ``exchanges`` so binding reuses them."""
    responses = {}

    def response(ref):
        if ref not in responses:
            try:
                item = exchanges.get(ref) or traffic.exchange(project_id, ref, full=True)
            except repo.SolvingConflict:
                # Unreadable traffic cannot vouch for a quote; binding reports it.
                responses[ref] = ("", "traffic_unreadable")
            else:
                exchanges[ref] = item
                decoded, err = _decode_traffic_body(item["resp_head"], item["resp_body"])
                if err is not None:
                    responses[ref] = ("", err)
                else:
                    body_text = decoded.decode("utf-8", errors="replace")
                    raw_text = _normalized(item["resp_head"] + "\n" + body_text)
                    masked_text = _normalized(traffic.redact_head(item["resp_head"]) + "\n" + body_text)
                    responses[ref] = ((raw_text, masked_text), None)
        return responses[ref]

    checked = []
    for quote in quotes:
        norm_quote = _normalized(quote["quote"])
        if quote["source"] == "fact":
            matched = bool(norm_quote) and norm_quote in _normalized(facts[quote["ref"]]["evidence"])
            err = None
        else:
            sources, err = response(quote["ref"])
            matched = (
                bool(norm_quote)
                and err is None
                and norm_quote != traffic.REDACTED_HEADER_VALUE
                and (norm_quote in sources[0] or norm_quote in sources[1])
            )
        entry = {
            **quote,
            "matched": matched,
        }
        if err is not None:
            entry["decode_error"] = err
        checked.append(entry)
    return checked


def downgrade_reason(
    data, *, traffic_refs=(), require_traffic_proof=False, oob_interactions=None
):
    """Why a verified claim does not hold; None when it does or is not claimed.

    ``require_traffic_proof`` (DAST with recording): Fact text is the Agent's
    own words, so a verified claim must also quote the target's recorded
    response on a proof or verification exchange, OR supply verified managed
    OOB callback proof (for Blind SSRF/XXE/RCE/Async SSTI/Blind XSS)."""
    if data["verification_status"] != "verified":
        return None
    if data["poe_level"] < VERIFIED_MIN_POE:
        return f"verified 需要 poe_level ≥ {VERIFIED_MIN_POE}，本报告为 L{data['poe_level']}"
    oob_verified = has_verified_oob_evidence(data, oob_interactions=oob_interactions)
    quotes = data.get("evidence_quotes") or []
    if not quotes and not oob_verified:
        return "verified 需要至少一条 evidence_quotes 逐字命中所引证据原文"
    if quotes and not all(quote["matched"] for quote in quotes):
        return "verified 要求全部 evidence_quotes 逐字命中所引证据原文"
    if any(len(_normalized(quote["quote"])) < VERIFIED_MIN_QUOTE_CHARS for quote in quotes):
        return f"verified 要求每条 evidence_quotes 至少包含 {VERIFIED_MIN_QUOTE_CHARS} 个有效字符"
    traffic_quotes = [q for q in quotes if q["source"] == "traffic"]
    proof_ids = {ref.traffic_id for ref in traffic_refs if ref.role in {"proof", "verification"}}
    quotes_proof = any(q["ref"] in proof_ids for q in traffic_quotes)
    if require_traffic_proof and not quotes_proof and not oob_verified:
        return "verified 需要至少一条 evidence_quotes 逐字引用 proof 或 verification 角色的录制流量响应"
    if traffic_quotes and traffic_refs and not quotes_proof and not oob_verified:
        return "verified 引用录制流量时需至少一条 proof 或 verification 角色流量"
    return None


def raise_verification(conn, project_id, finding_id, poe_level, verification_status):
    """Apply newer evidence to a Finding without ever lowering it: the higher
    PoE level wins and ``verified`` sticks. Returns True when anything rose."""
    findings = t.security_findings
    where = (findings.c.project_id == project_id, findings.c.id == finding_id)
    current = conn.execute(
        select(findings.c.poe_level, findings.c.verification_status).where(*where)
    ).mappings().one_or_none()
    if current is None:
        return False
    promote = verification_status == "verified" and current["verification_status"] != "verified"
    if poe_level <= current["poe_level"] and not promote:
        return False
    conn.execute(update(findings).where(*where).values(
        poe_level=max(current["poe_level"], poe_level),
        verification_status="verified" if promote else current["verification_status"],
        updated_at=utc_now(),
    ))
    return True


def _parse_status_code(exchange: Mapping[str, Any]) -> int | None:
    raw_status = exchange.get("status")
    if raw_status is None:
        raw_status = exchange.get("http_status")
    if isinstance(raw_status, int):
        return raw_status
    if isinstance(raw_status, str) and raw_status.strip().isdigit():
        return int(raw_status.strip())
    resp_head = str(exchange.get("resp_head") or exchange.get("response_head") or "")
    first_line = resp_head.splitlines()[0] if resp_head else ""
    match = _HTTP_STATUS_LINE_RE.match(first_line.strip())
    if match:
        return int(match.group(1))
    return None


def _extract_response_text(exchange: Mapping[str, Any]) -> tuple[str, str]:
    """Return ``(headers_text, decoded_body_text)`` from a traffic exchange mapping."""
    resp_head = str(exchange.get("resp_head") or exchange.get("response_head") or "")
    if not resp_head and isinstance(exchange.get("headers"), Mapping):
        resp_head = "\n".join(f"{k}: {v}" for k, v in exchange["headers"].items())
    raw_body = exchange.get("resp_body")
    if raw_body is None:
        raw_body = exchange.get("body")
    if isinstance(raw_body, (bytes, bytearray)):
        decoded, err = _decode_traffic_body(resp_head, bytes(raw_body))
        body_text = "" if err is not None else decoded.decode("utf-8", errors="replace")
    elif raw_body is None:
        body_text = ""
    else:
        body_text = str(raw_body)
    return resp_head, body_text


def _extract_request_headers(exchange: Mapping[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    req_head = str(exchange.get("req_head") or exchange.get("request_head") or "")
    if req_head:
        for line in req_head.splitlines()[1:]:
            name, sep, value = line.partition(":")
            if sep and name.strip():
                headers[name.strip().lower()] = value.strip()
    raw_headers = exchange.get("request_headers") or exchange.get("req_headers")
    if isinstance(raw_headers, Mapping):
        for name, value in raw_headers.items():
            if str(name).strip():
                headers[str(name).strip().lower()] = str(value).strip()
    return headers


def _try_parse_json(text: str) -> Any:
    stripped = (text or "").strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        return None


def _strip_volatile(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_volatile(v)
            for k, v in sorted(obj.items())
            if str(k).strip().lower() not in _VOLATILE_JSON_KEYS
        }
    if isinstance(obj, list):
        return [_strip_volatile(item) for item in obj]
    return obj


def _json_has_payload_data(payload: Mapping[str, Any]) -> bool:
    for key in ("data", "result", "results", "items", "records", "payload", "rows", "user", "order"):
        if key in payload:
            val = payload[key]
            if val is not None and val != [] and val != {} and val != "":
                return True
    return False


def detect_soft_deny(status: int | None, body_text: str) -> str | None:
    """Detect HTTP 4xx/5xx denials as well as HTTP 200 soft-deny JSON/text envelopes."""
    if status is not None and status >= 400:
        return f"http_status_{status}"
    parsed = _try_parse_json(body_text)
    if isinstance(parsed, dict):
        for code_key in ("code", "status", "statusCode", "errcode", "errno", "error_code"):
            raw_code = parsed.get(code_key)
            if isinstance(raw_code, bool):
                continue
            code_int: int | None = None
            if isinstance(raw_code, int):
                code_int = raw_code
            elif isinstance(raw_code, str) and raw_code.strip().isdigit():
                code_int = int(raw_code.strip())
            if code_int is not None and (
                code_int in _SOFT_DENY_CODES or (400 <= code_int <= 499)
            ):
                return f"json_error_code:{code_key}={code_int}"
        for flag_key in ("success", "ok", "authorized", "allowed"):
            if flag_key in parsed and parsed[flag_key] is False:
                return f"json_false_flag:{flag_key}=false"
        has_data = _json_has_payload_data(parsed)
        for err_key in ("error", "err", "errorMessage", "errMsg"):
            err_val = parsed.get(err_key)
            if err_val and not has_data:
                return f"json_error_field:{err_key}"
        msg_fragments = [
            str(parsed.get(k))
            for k in ("msg", "message", "detail", "reason", "error", "errMsg", "errorMessage")
            if parsed.get(k) is not None
        ]
        if msg_fragments:
            combined_msg = " ".join(msg_fragments)
            for pattern in _SOFT_DENY_PATTERNS:
                if pattern.search(combined_msg):
                    return f"soft_deny_message:{pattern.pattern}"
        if not has_data and any(
            k in parsed and parsed[k] in (None, [], {}, "")
            for k in ("data", "result", "items", "records")
        ):
            for pattern in _SOFT_DENY_PATTERNS:
                if pattern.search(body_text):
                    return f"empty_data_soft_deny:{pattern.pattern}"
    for pattern in _SOFT_DENY_PATTERNS:
        if pattern.search(body_text or ""):
            return f"soft_deny_text:{pattern.pattern}"
    return None


def responses_structurally_equivalent(
    left: Mapping[str, Any], right: Mapping[str, Any]
) -> bool:
    """Return True when two HTTP exchanges have equivalent status and semantic body."""
    left_status = _parse_status_code(left)
    right_status = _parse_status_code(right)
    if left_status != right_status:
        return False
    _, left_body = _extract_response_text(left)
    _, right_body = _extract_response_text(right)
    left_json = _try_parse_json(left_body)
    right_json = _try_parse_json(right_body)
    if left_json is not None and right_json is not None:
        return _strip_volatile(left_json) == _strip_volatile(right_json)
    return _normalized(left_body) == _normalized(right_body)


def has_verified_oob_evidence(
    finding: Mapping[str, Any],
    *,
    oob_interactions: Sequence[Mapping[str, Any]] | None = None,
) -> bool:
    """Return True when verified managed OOB callback evidence (`callback_count >= 1`) exists."""
    contract = finding.get("causal_contract")
    contract_map = contract if isinstance(contract, Mapping) else {}
    target_probe_id = finding.get("oob_probe_id") or contract_map.get("oob_probe_id")
    target_project_id = finding.get("project_id") or contract_map.get("project_id")

    candidates: list[Mapping[str, Any]] = []
    if oob_interactions is not None:
        candidates.extend(item for item in oob_interactions if isinstance(item, Mapping))
    for source in (finding, contract_map):
        raw_list = source.get("oob_interactions")
        if isinstance(raw_list, list):
            candidates.extend(item for item in raw_list if isinstance(item, Mapping))
        raw_probe = source.get("oob_probe")
        if isinstance(raw_probe, Mapping):
            candidates.append(raw_probe)

    for probe in candidates:
        probe_project = probe.get("project_id")
        if target_project_id and probe_project and probe_project != target_project_id:
            continue
        probe_id = probe.get("probe_id") or probe.get("id")
        if target_probe_id and probe_id and probe_id != target_probe_id:
            continue
        count = probe.get("callback_count")
        interactions = probe.get("interactions")
        if isinstance(count, int) and count >= 1:
            if interactions is None or (isinstance(interactions, list) and len(interactions) >= 1):
                return True
        elif probe.get("received_at") and probe.get("protocol"):
            # Individual interaction record directly supplied.
            return True
    return False


def _canonical_role(role: str) -> str:
    lowered = str(role or "").strip().lower()
    if lowered in {"owner_baseline", "baseline"}:
        return "owner_baseline"
    if lowered in {"attacker_proof", "proof"}:
        return "attacker_proof"
    if lowered in {
        "unauth_or_nonexistent_control",
        "nonexistent_control",
        "unauth_control",
        "verification",
    }:
        return "unauth_or_nonexistent_control"
    if lowered == "attacker_baseline":
        return "attacker_baseline"
    return lowered


def _resolve_control_exchanges(
    finding: Mapping[str, Any],
    *,
    exchanges: Mapping[str, Mapping[str, Any]] | None = None,
    traffic_refs: Sequence[Any] = (),
) -> dict[str, Mapping[str, Any]]:
    resolved: dict[str, Mapping[str, Any]] = {}
    exchange_map = exchanges or {}
    contract = finding.get("causal_contract")
    contract_map = contract if isinstance(contract, Mapping) else {}

    # 1. Direct control mappings on finding / causal_contract.
    for container in (finding, contract_map):
        for key in ("control_traffic", "traffic_controls", "controls"):
            raw = container.get(key)
            if isinstance(raw, Mapping):
                for raw_role, entry in raw.items():
                    canonical = _canonical_role(raw_role)
                    if isinstance(entry, Mapping):
                        resolved[canonical] = entry
                    elif isinstance(entry, str) and entry in exchange_map:
                        resolved[canonical] = exchange_map[entry]

    # 2. TrafficRef sequence or dict list (`traffic_refs`).
    refs = list(traffic_refs)
    if not refs:
        raw_refs = finding.get("traffic_refs") or contract_map.get("traffic_refs") or ()
        if isinstance(raw_refs, Sequence) and not isinstance(raw_refs, (str, bytes)):
            refs = list(raw_refs)
    for ref in refs:
        if isinstance(ref, Mapping):
            role = ref.get("role") or ref.get("evidence_role") or ""
            tid = ref.get("traffic_id") or ref.get("id") or ""
            inline_ex = ref.get("exchange")
        else:
            role = getattr(ref, "role", "")
            tid = getattr(ref, "traffic_id", "")
            inline_ex = None
        canonical = _canonical_role(role)
        if isinstance(inline_ex, Mapping):
            resolved.setdefault(canonical, inline_ex)
        elif tid and tid in exchange_map:
            resolved.setdefault(canonical, exchange_map[tid])

    return resolved


def _infer_contract_kind(
    finding: Mapping[str, Any],
    *,
    contract_kind: str | None = None,
    oob_interactions: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    contract = finding.get("causal_contract")
    contract_map = contract if isinstance(contract, Mapping) else {}
    explicit = (
        contract_kind
        or finding.get("contract_kind")
        or contract_map.get("contract_kind")
        or contract_map.get("kind")
    )
    if explicit:
        norm = str(explicit).strip().lower().replace("-", "_").replace(" ", "_")
        if norm in _IDOR_KINDS:
            return "idor"
        if norm in _FORGED_CREDENTIAL_KINDS:
            return "forged_credential"
        if norm in _OOB_BLIND_KINDS:
            return "oob_blind"
        if norm in _DATA_EXPOSURE_KINDS:
            return "data_exposure"
        return norm

    threat = str(finding.get("threat_class") or "").strip().lower().replace("-", "_").replace(" ", "_")
    cwes = {str(c).upper() for c in (finding.get("cwe_ids") or [])}

    if threat in _OOB_BLIND_KINDS or any(
        kw in threat for kw in ("blind_ssrf", "blind_xxe", "blind_rce", "async_ssti", "blind_ssti", "blind_xss", "oob")
    ):
        return "oob_blind"
    if oob_interactions or finding.get("oob_probe_id") or contract_map.get("oob_probe_id"):
        if "blind" in threat or "ssrf" in threat or "xxe" in threat or "rce" in threat or "ssti" in threat or "xss" in threat:
            return "oob_blind"
    if threat in _FORGED_CREDENTIAL_KINDS or any(
        kw in threat for kw in ("forged", "jwt_forg", "token_forg", "session_forg", "privilege_escalation", "auth_bypass")
    ):
        return "forged_credential"
    if threat in _IDOR_KINDS or (cwes & _IDOR_CWES) or any(
        kw in threat for kw in ("idor", "bola", "bfla", "broken_access_control")
    ):
        return "idor"
    if threat in _DATA_EXPOSURE_KINDS or any(
        k in finding or k in contract_map
        for k in ("verified_sample_count", "reported_total_count", "claimed_exported_count")
    ):
        return "data_exposure"
    return "generic"


def _evaluate_idor_contract(
    finding: Mapping[str, Any],
    controls: Mapping[str, Mapping[str, Any]],
) -> tuple[list[str], dict[str, Any]]:
    violations: list[str] = []
    checks: dict[str, Any] = {}
    contract = finding.get("causal_contract")
    contract_map = contract if isinstance(contract, Mapping) else {}

    required_roles = ("owner_baseline", "attacker_proof", "unauth_or_nonexistent_control")
    missing_roles = [role for role in required_roles if role not in controls]
    checks["present_control_roles"] = sorted(controls.keys())
    if missing_roles:
        for role in missing_roles:
            violations.append(f"missing_control_role:{role}")

    target_id = finding.get("target_object_id")
    if target_id is None:
        target_id = contract_map.get("target_object_id")
    attacker_id = finding.get("attacker_object_id")
    if attacker_id is None:
        attacker_id = contract_map.get("attacker_object_id")

    target_str = str(target_id).strip() if target_id is not None else ""
    attacker_str = str(attacker_id).strip() if attacker_id is not None else ""
    checks["target_object_id"] = target_str
    checks["attacker_object_id"] = attacker_str

    if not target_str:
        violations.append("missing_target_object_id")
    if not attacker_str:
        violations.append("missing_attacker_object_id")
    if target_str and attacker_str and target_str == attacker_str:
        violations.append("target_equals_attacker_object_id")

    proof = controls.get("attacker_proof")
    if proof is not None:
        proof_status = _parse_status_code(proof)
        proof_head, proof_body = _extract_response_text(proof)
        proof_text = f"{proof_head}\n{proof_body}"
        checks["attacker_proof_status"] = proof_status

        if proof_status is not None and not (200 <= proof_status < 300):
            violations.append(f"attacker_proof_non_2xx:{proof_status}")

        soft_deny = detect_soft_deny(proof_status, proof_body)
        checks["soft_deny"] = soft_deny
        if soft_deny is not None:
            violations.append(f"http_200_soft_deny:{soft_deny}")

        if target_str:
            target_in_proof = target_str in proof_text
            checks["target_in_attacker_proof"] = target_in_proof
            if not target_in_proof:
                if attacker_str and attacker_str in proof_body:
                    violations.append(
                        "self_data_idor:attacker_proof_returned_attacker_object_id_instead_of_target"
                    )
                else:
                    violations.append("target_object_id_missing_in_attacker_proof")

        attacker_baseline = controls.get("attacker_baseline")
        if attacker_baseline is not None and responses_structurally_equivalent(
            proof, attacker_baseline
        ):
            violations.append("self_data_idor:attacker_proof_identical_to_attacker_baseline")

    control = controls.get("unauth_or_nonexistent_control")
    if proof is not None and control is not None:
        equivalent = responses_structurally_equivalent(proof, control)
        checks["control_distinct_from_proof"] = not equivalent
        if equivalent:
            violations.append(
                "control_not_distinct_from_proof:unauth_or_nonexistent_control_matches_attacker_proof"
            )

    return violations, checks


def _evaluate_data_exposure_contract(
    finding: Mapping[str, Any],
    *,
    strict: bool = True,
) -> tuple[list[str], dict[str, Any]]:
    violations: list[str] = []
    checks: dict[str, Any] = {}
    contract = finding.get("causal_contract")
    contract_map = contract if isinstance(contract, Mapping) else {}
    exposure = finding.get("data_exposure")
    exposure_map = exposure if isinstance(exposure, Mapping) else {}

    def _pick(key: str) -> Any:
        for src in (finding, exposure_map, contract_map):
            if key in src and src[key] is not None:
                return src[key]
        return None

    verified_samples_count = _pick("verified_sample_count")
    reported_total = _pick("reported_total_count")
    claimed_exported = _pick("claimed_exported_count")
    verified_samples = _pick("verified_samples")

    checks["verified_sample_count"] = verified_samples_count
    checks["reported_total_count"] = reported_total
    if claimed_exported is not None:
        checks["claimed_exported_count"] = claimed_exported

    has_any_volume = any(
        v is not None for v in (verified_samples_count, reported_total, claimed_exported)
    )
    if not has_any_volume and not strict:
        return violations, checks

    if strict and verified_samples_count is None:
        violations.append("missing_verified_sample_count")
    if verified_samples_count is not None and (
        isinstance(verified_samples_count, bool)
        or not isinstance(verified_samples_count, int)
        or verified_samples_count < 0
    ):
        violations.append("invalid_verified_sample_count")
        return violations, checks

    if reported_total is not None and (
        isinstance(reported_total, bool)
        or not isinstance(reported_total, int)
        or reported_total < 0
    ):
        violations.append("invalid_reported_total_count")
        return violations, checks

    severity = str(finding.get("severity") or "").strip().lower()
    poe_level = finding.get("poe_level")
    status = str(finding.get("verification_status") or "").strip().lower()

    if verified_samples_count == 0 and (
        (reported_total is not None and reported_total > 0)
        or severity in {"high", "critical"}
        or (isinstance(poe_level, int) and poe_level >= VERIFIED_MIN_POE)
        or status == "verified"
    ):
        violations.append(
            "zero_verified_samples_with_reported_total:cannot_claim_impact_from_metadata_total_alone"
        )

    if (
        isinstance(verified_samples, list)
        and isinstance(verified_samples_count, int)
        and verified_samples_count > len(verified_samples)
    ):
        violations.append("verified_sample_count_exceeds_actual_samples")

    if (
        isinstance(claimed_exported, int)
        and isinstance(reported_total, int)
        and isinstance(verified_samples_count, int)
        and claimed_exported == reported_total
        and reported_total > verified_samples_count
    ):
        violations.append("metadata_total_conflated_as_verified_export")

    if (
        isinstance(reported_total, int)
        and isinstance(verified_samples_count, int)
        and reported_total > verified_samples_count
    ):
        claim_text = " ".join(
            str(finding.get(k) or "") for k in ("title", "mechanism", "risk_summary")
        )
        for match in _EXPORT_CLAIM_VERB_RE.finditer(claim_text):
            claimed_num = int(match.group(1).replace(",", ""))
            if claimed_num == reported_total and (
                verified_samples_count == 0 or reported_total >= 10 * max(1, verified_samples_count)
            ):
                violations.append("metadata_total_conflated_as_verified_export_in_claim")
                break

    return violations, checks


def _evaluate_forged_credential_contract(
    finding: Mapping[str, Any],
    controls: Mapping[str, Mapping[str, Any]],
    exchanges: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    violations: list[str] = []
    checks: dict[str, Any] = {}
    contract = finding.get("causal_contract")
    contract_map = contract if isinstance(contract, Mapping) else {}

    offline_only = bool(finding.get("offline_only") or contract_map.get("offline_only"))
    checks["offline_only"] = offline_only
    if offline_only:
        violations.append("offline_only_credential_forgery:server_acceptance_proof_required")

    candidate_exchanges: list[Mapping[str, Any]] = []
    for role in ("attacker_proof", "unauth_or_nonexistent_control"):
        if role in controls:
            candidate_exchanges.append(controls[role])
    if not candidate_exchanges and exchanges:
        candidate_exchanges.extend(exchanges.values())

    if not candidate_exchanges:
        violations.append("missing_server_acceptance_proof:no_protected_endpoint_traffic")
        return violations, checks

    accepted = False
    saw_credential_header = False
    saw_2xx = False
    soft_deny_reason: str | None = None
    expected_marker = (
        finding.get("expected_privileged_marker")
        or contract_map.get("expected_privileged_marker")
    )

    for exchange in candidate_exchanges:
        req_headers = _extract_request_headers(exchange)
        carries_cred = bool(exchange.get("credential_carried")) or any(
            name in _CREDENTIAL_HEADER_NAMES and bool(val)
            for name, val in req_headers.items()
        )
        status = _parse_status_code(exchange)
        _, body_text = _extract_response_text(exchange)
        deny = detect_soft_deny(status, body_text)
        if carries_cred:
            saw_credential_header = True
        if status is not None and 200 <= status < 300:
            saw_2xx = True
        if deny is not None:
            soft_deny_reason = deny
            continue
        if carries_cred and status is not None and 200 <= status < 300 and body_text.strip():
            if expected_marker and str(expected_marker) not in body_text:
                continue
            accepted = True
            break

    checks["credential_carried_in_request"] = saw_credential_header
    checks["protected_endpoint_2xx"] = saw_2xx
    checks["server_accepted_forged_credential"] = accepted

    if not saw_credential_header:
        violations.append("missing_forged_credential_in_request_headers")
    if not saw_2xx:
        violations.append("forged_credential_rejected_non_2xx")
    elif soft_deny_reason is not None and not accepted:
        violations.append(f"http_200_soft_deny:{soft_deny_reason}")
    elif not accepted:
        violations.append("missing_authorized_protected_endpoint_data")

    return violations, checks


def _evaluate_oob_blind_contract(
    finding: Mapping[str, Any],
    *,
    oob_interactions: Sequence[Mapping[str, Any]] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    verified = has_verified_oob_evidence(finding, oob_interactions=oob_interactions)
    checks: dict[str, Any] = {
        "oob_verified": verified,
        "oob_probe_id": finding.get("oob_probe_id")
        or (finding.get("causal_contract") or {}).get("oob_probe_id"),
    }
    violations: list[str] = []
    if not verified:
        violations.append("no_verified_oob_callback:requires_callback_count_gte_1")
    return violations, checks


def evaluate_causal_contract(
    finding: Mapping[str, Any],
    *,
    exchanges: Mapping[str, Mapping[str, Any]] | None = None,
    traffic_refs: Sequence[Any] = (),
    oob_interactions: Sequence[Mapping[str, Any]] | None = None,
    contract_kind: str | None = None,
) -> CausalContractResult:
    """Evaluate a Finding against Structured Causal Control Contracts (P3-C4).

    Contracts:
      - ``idor`` (IDOR / BOLA / BFLA / broken_access_control): requires 3 traffic
        control roles (owner_baseline, attacker_proof, unauth_or_nonexistent_control),
        distinct target_object_id vs attacker_object_id appearing in attacker_proof,
        no HTTP 200 soft-deny, and structural difference from control traffic.
      - ``data_exposure``: enforces verified_sample_count vs reported_total_count
        separation and blocks metadata-total inflation/conflation.
      - ``forged_credential`` (privilege escalation / auth bypass): requires real
        server-response 2xx authorized traffic carrying the forged credential.
      - ``oob_blind`` (Blind SSRF/XXE/RCE/Async SSTI/Blind XSS): accepts verified
        managed OOB callbacks (`callback_count >= 1`) as first-class proof.
    """
    kind = _infer_contract_kind(
        finding,
        contract_kind=contract_kind,
        oob_interactions=oob_interactions,
    )
    controls = _resolve_control_exchanges(
        finding,
        exchanges=exchanges,
        traffic_refs=traffic_refs,
    )

    violations: list[str] = []
    checks: dict[str, Any] = {}

    if kind == "idor":
        v, c = _evaluate_idor_contract(finding, controls)
        violations.extend(v)
        checks.update(c)
        # Also apply data exposure volume guard whenever volume fields are present.
        vol_v, vol_c = _evaluate_data_exposure_contract(finding, strict=False)
        violations.extend(vol_v)
        if vol_c:
            checks["data_exposure"] = vol_c
    elif kind == "data_exposure":
        v, c = _evaluate_data_exposure_contract(finding, strict=True)
        violations.extend(v)
        checks.update(c)
    elif kind == "forged_credential":
        v, c = _evaluate_forged_credential_contract(finding, controls, exchanges=exchanges)
        violations.extend(v)
        checks.update(c)
    elif kind == "oob_blind":
        v, c = _evaluate_oob_blind_contract(finding, oob_interactions=oob_interactions)
        violations.extend(v)
        checks.update(c)
    else:
        # Generic findings still undergo non-strict volume inflation checks if volume
        # fields are supplied, and soft-deny check if an attacker_proof exchange is present.
        vol_v, vol_c = _evaluate_data_exposure_contract(finding, strict=False)
        violations.extend(vol_v)
        if vol_c:
            checks["data_exposure"] = vol_c
        proof = controls.get("attacker_proof")
        if proof is not None:
            status = _parse_status_code(proof)
            _, body_text = _extract_response_text(proof)
            deny = detect_soft_deny(status, body_text)
            if deny is not None:
                violations.append(f"http_200_soft_deny:{deny}")

    passed = len(violations) == 0
    reason = None if passed else "; ".join(violations)
    return CausalContractResult(
        passed=passed,
        contract_kind=kind,
        violations=violations,
        checks=checks,
        reason=reason,
    )
