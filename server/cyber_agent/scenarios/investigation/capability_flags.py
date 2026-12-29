"""Project-level capability feature flags supporting Shadow rollout & instant rollback.

Every roadmap capability pipeline (passive ingestion, static harvester, Tier-0 diff,
Attack Primitive Graph / Reactive Chain Matcher, OOB callbacks, Skeptic Verifier,
Verified Playbook Memory, gateway policy enforcement, and token budgeting) is gated
by project-granularity flags stored in ``investigation_projects.capability_flags_json``.
Disabling a flag immediately rolls that project back to the baseline FGS execution
path while preserving all persisted facts, primitives, and historical versions.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import Field
from sqlalchemy import select, update

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation.models import StrictModel

PROJECTS = t.investigation_projects

DEFAULT_FLAGS: dict[str, bool | str] = {
    "passive_ingestion": True,
    "passive_ingestion_shadow": False,
    "passive_signals": True,
    "static_harvester": True,
    "harness_kit": True,
    "tier0_diff": True,
    "isolated_browser_contexts": True,
    "policy_enforcement": True,
    "token_budget": True,
    "primitive_graph": True,
    "chain_matcher": True,
    "hypothesis_tree": True,
    "oob_callbacks": True,
    "skeptic_verifier": True,
    "skeptic_verifier_mode": "shadow",  # "shadow" (observe-only) | "enforce" (high/critical gate)
    "playbook_memory": True,
}

# Mapping from feature flag to project-type capability required for it to be enabled.
FLAG_TO_CAPABILITY: dict[str, str] = {
    "passive_ingestion": "passive_ingestion",
    "passive_ingestion_shadow": "passive_ingestion",
    "passive_signals": "passive_signals",
    "static_harvester": "static_harvester",
    "harness_kit": "harness_kit",
    "tier0_diff": "tier0_diff",
    "isolated_browser_contexts": "isolated_browser_contexts",
    "policy_enforcement": "policy_enforcement",
    "token_budget": "token_budget",
    "primitive_graph": "primitive_graph",
    "chain_matcher": "primitive_graph",
    "hypothesis_tree": "hypothesis_tree",
    "oob_callbacks": "oob_callbacks",
    "skeptic_verifier": "skeptic_verifier",
    "skeptic_verifier_mode": "skeptic_verifier",
    "playbook_memory": "playbook_memory",
}


class CapabilityFlagsUpdate(StrictModel):
    passive_ingestion: bool | None = Field(default=None, strict=True)
    passive_ingestion_shadow: bool | None = Field(default=None, strict=True)
    passive_signals: bool | None = Field(default=None, strict=True)
    static_harvester: bool | None = Field(default=None, strict=True)
    harness_kit: bool | None = Field(default=None, strict=True)
    tier0_diff: bool | None = Field(default=None, strict=True)
    isolated_browser_contexts: bool | None = Field(default=None, strict=True)
    policy_enforcement: bool | None = Field(default=None, strict=True)
    token_budget: bool | None = Field(default=None, strict=True)
    primitive_graph: bool | None = Field(default=None, strict=True)
    chain_matcher: bool | None = Field(default=None, strict=True)
    hypothesis_tree: bool | None = Field(default=None, strict=True)
    oob_callbacks: bool | None = Field(default=None, strict=True)
    skeptic_verifier: bool | None = Field(default=None, strict=True)
    skeptic_verifier_mode: Literal["shadow", "enforce"] | None = None
    playbook_memory: bool | None = Field(default=None, strict=True)


def _parse_flags_dict(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, (str, bytes)):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            return None
    return raw if isinstance(raw, dict) else None


def resolve(
    raw: dict | str | bytes | None,
    *,
    project_capabilities: tuple[str, ...] | list[str] | set[str] | None = None,
) -> dict[str, bool | str]:
    """Merge persisted per-project overrides onto safe defaults, honoring project capabilities."""
    merged: dict[str, bool | str] = dict(DEFAULT_FLAGS)
    parsed = _parse_flags_dict(raw)
    if parsed is not None:
        for key, value in parsed.items():
            if key in DEFAULT_FLAGS and value is not None:
                merged[key] = value
    if project_capabilities is not None:
        cap_set = set(project_capabilities)
        for key, cap in FLAG_TO_CAPABILITY.items():
            if cap not in cap_set:
                merged[key] = False if isinstance(DEFAULT_FLAGS[key], bool) else "shadow"
    return merged


def is_enabled(
    flags: dict[str, bool | str] | str | bytes | None,
    name: str,
    *,
    project_capabilities: tuple[str, ...] | list[str] | set[str] | None = None,
) -> bool:
    resolved = resolve(flags, project_capabilities=project_capabilities)
    value = resolved.get(name)
    return bool(value) if isinstance(value, bool) else value == "enforce"


def load(conn, project) -> dict[str, bool | str]:
    row = conn.execute(
        select(PROJECTS.c.capability_flags_json).where(PROJECTS.c.project_id == project.id)
    ).scalar_one_or_none()
    return resolve(row, project_capabilities=getattr(project, "capabilities", None))


def save(conn, project, changes: dict[str, bool | str]) -> dict[str, bool | str]:
    current = load(conn, project)
    cap_set = set(getattr(project, "capabilities", ()))
    for key, value in changes.items():
        if key not in DEFAULT_FLAGS:
            raise ValueError(f"unknown capability flag: {key}")
        required_cap = FLAG_TO_CAPABILITY[key]
        if required_cap not in cap_set:
            project.require_capability(required_cap)
        current[key] = value
    conn.execute(
        update(PROJECTS)
        .where(PROJECTS.c.project_id == project.id)
        .values(capability_flags_json=current)
    )
    return resolve(current, project_capabilities=getattr(project, "capabilities", None))
