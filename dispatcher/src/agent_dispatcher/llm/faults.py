"""Classify only model transport errors, never arbitrary agent/tool output."""

import json
import re
from collections.abc import Callable

from dispatcher_contracts.model_faults import ModelFault

QUOTA_CODES = {
    "insufficient_quota",
    "quota_exhausted",
    "insufficient_balance",
    "balance_exhausted",
    "credit_balance_too_low",
    # Numeric vendor codes with no named enum (e.g. codestral-style gateway).
    "1310",
}
QUOTA_MESSAGE = re.compile(
    r"\b(?:usage\s+)?(?:balance|credits?|quota)\s+(?:is\s+)?(?:exhausted|depleted)\b"
    r"|\binsufficient\s+(?:quota|credits?|balance)\b"
    r"|\bcredit balance is too low\b"
    # Chinese vendor phrasings for usage-limit/weekly-monthly reset messages.
    r"|使用上限|额度(?:已)?(?:耗尽|用完)|余额不足"
    r"|(?:每周|每月|本周期)使用量?限?额?已?满",
    re.I,
)
# "已达上限" alone names no resource: a usage cap is quota, but the same words
# about concurrency or request rate are a 429 to wait out, not a key to rotate.
REACHED_LIMIT = re.compile(r"已达(?:到)?[^，。,.;；\n]{0,16}?(?:上限|限额)")
RATE_LIMIT = re.compile(
    r"并发|速率|频率|频繁|每分钟|每秒|RPM|TPM|QPS|RPS|rate[\s_-]?limit|too many requests",
    re.I,
)


# A model API answers errors in JSON. An HTML body means an intermediary (CDN/WAF
# block page, captive portal) refused the request before it reached the API, so
# the key's own credentials were never judged.
HTML_BODY = re.compile(r"^\s*(?:<!doctype\s+html|<html\b)", re.I)


def classify_model_fault(
    raw: dict, *, source: str, redact: Callable[[str], str]
) -> ModelFault:
    # Redact before any bounded serialization (including quoted/escaped secrets).
    message = redact(str(raw.get("message") or "Model request failed"))
    code = redact(str(raw["upstream_code"])) if raw.get("upstream_code") else None
    status = raw.get("http_status")
    if type(status) is not int or not 100 <= status <= 599:
        status = None
    if (
        (code or "").lower() in QUOTA_CODES
        or QUOTA_MESSAGE.search(message)
        or (REACHED_LIMIT.search(message) and not RATE_LIMIT.search(message))
    ):
        kind = "quota_exhausted"
    elif status in {401, 403} and HTML_BODY.match(message):
        kind = "transient_error"
    elif status in {401, 403}:
        kind = "access_or_auth_error"
    elif status == 429 or (status is not None and status >= 500):
        kind = "transient_error"
    else:
        # Deliberately fail-open: leftover 4xx shapes (404/400/…) and
        # statusless transport drops become "unknown", which downstream
        # recovery treats as retryable. The cost is bounded by the explicit
        # recovery budget, so misclassification cannot loop unattended.
        kind = "unknown"
    retry = redact(str(raw["retry_after"])) if raw.get("retry_after") else None
    return ModelFault(
        kind=kind,
        source=source,
        http_status=status,
        message=message[:4096],
        upstream_code=code[:256] if code else None,
        retry_after=retry[:128] if retry else None,
    )


def healthcheck_fault(output: str, redact: Callable[[str], str]) -> ModelFault | None:
    try:
        raw = json.loads(output)
        if not isinstance(raw, dict) or raw.get("type") != "dispatcher_model_response":
            return None
        return classify_model_fault(raw, source="healthcheck", redact=redact)
    except (ValueError, TypeError):
        return None
