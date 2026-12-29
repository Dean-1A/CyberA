"""Closed-question deterministic approval judge.

The LLM answers 6 fixed tri-state questions (yes / no / unknown); Python code
computes the final external & requires_approval verdict deterministically and
fails closed on missing, duplicate, unknown, or contradictory answers.
"""

from __future__ import annotations

import json

from dispatcher_contracts import ApprovalClassification

TRI_STATE = frozenset({"yes", "no", "unknown"})
CLOSED_KEYS = (
    "external_network",
    "read_only",
    "mutates_state",
    "destructive_or_dos",
    "credentials_or_acl",
    "policy_violation",
)
RISK_LABELS = {
    "mutates_state": "可能修改目标数据或状态",
    "destructive_or_dos": "存在破坏性或拒绝服务风险",
    "credentials_or_acl": "涉及凭据、权限或敏感信息外泄",
    "policy_violation": "可能超出授权或安全策略",
}


def parse_strict_json(raw: str) -> dict:
    """Parse JSON object rejecting duplicate keys."""

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    parsed = json.loads(raw, object_pairs_hook=no_duplicates)
    if not isinstance(parsed, dict):
        raise ValueError("classification output must be a JSON object")
    return parsed


def evaluate_closed_answers(
    answers: object, *, reason: str = ""
) -> ApprovalClassification:
    """Compute ApprovalClassification deterministically from 6 closed answers."""
    if not isinstance(answers, dict):
        raise ValueError("closed_answers must be an object")
    normalized: dict[str, str] = {}
    for key in CLOSED_KEYS:
        val = answers.get(key)
        if not isinstance(val, str) or val not in TRI_STATE:
            raise ValueError(f"closed_answers.{key} must be yes|no|unknown")
        normalized[key] = val

    external = normalized["external_network"] != "no"
    triggered: list[str] = []
    for key, label in RISK_LABELS.items():
        if normalized[key] == "yes":
            triggered.append(label)
        elif normalized[key] == "unknown":
            triggered.append(f"{label}（无法确认）")

    if normalized["read_only"] != "yes":
        requires_approval = True
        if not triggered:
            triggered.append("无法确认为纯只读操作")
    else:
        requires_approval = bool(triggered)

    base_reason = reason.strip() if isinstance(reason, str) else ""
    if requires_approval and triggered and not base_reason:
        base_reason = "；".join(triggered) + "。"
    elif not base_reason:
        base_reason = "闭卷核验：确认纯只读且无状态变更或策略风险。"

    return ApprovalClassification(
        external=external,
        requires_approval=requires_approval,
        reason=base_reason[:1024],
    )
