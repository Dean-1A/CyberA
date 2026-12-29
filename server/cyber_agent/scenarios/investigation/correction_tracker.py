"""Reverse dependency lookup and idempotent transactional review queue for fact changes.

When a Fact is withdrawn or corrected, this module identifies the exact set of
dependent Findings, SubGoals, Digest versions, and ProjectOutcomes within the
same project and enqueues deduplicated review items inside the caller's DB
transaction so queue writes commit or roll back atomically with the correction.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from sqlalchemy import insert, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, ResourceMissing
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now

TARGET_FINDING = "finding"
TARGET_SUBGOAL = "subgoal"
TARGET_DIGEST_VERSION = "digest_version"
TARGET_PROJECT_OUTCOME = "project_outcome"

STATUS_PENDING = "pending"
STATUS_REVIEWED = "reviewed"
STATUS_DISMISSED = "dismissed"
STATUS_RESOLVED = "resolved"

VALID_QUEUE_STATUSES = frozenset(
    {STATUS_PENDING, STATUS_REVIEWED, STATUS_DISMISSED, STATUS_RESOLVED}
)
VALID_RESOLVE_STATUSES = frozenset({STATUS_REVIEWED, STATUS_DISMISSED, STATUS_RESOLVED})

_QUEUE = t.investigation_review_queue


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
    """Acquire the shared project row lock before dedup inserts or item resolution."""
    from cyber_agent.scenarios.investigation import repository as repo

    try:
        repo.scope(conn, project_id, lock=True)
        return
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
    try:
        conn.execute(
            select(t.investigation_projects.c.project_id)
            .where(t.investigation_projects.c.project_id == project_id)
            .with_for_update()
        ).first()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise


def _parse_json(value: Any) -> Any:
    if isinstance(value, (str, bytes)):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return None
    return value


def _require_non_empty(
    value: str, field: str, *, max_len: int = 128, ascii_only: bool = False
) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise InvalidInput(f"{field} must be a non-empty string (<= {max_len} chars)")
    if ascii_only and (
        not value.isascii() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise InvalidInput(
            f"{field} must be a printable ASCII string (<= {max_len} chars)"
        )
    return value


def compute_dedup_key(
    project_id: str,
    target_kind: str,
    target_id: str,
    fact_id: str,
    trigger_kind: str,
) -> str:
    """Deterministic SHA-256 deduplication key for a review queue entry."""
    payload = f"{project_id}:{target_kind}:{target_id}:{fact_id}:{trigger_kind}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _manifest_references_fact(manifest: Any, fact_id: str) -> bool:
    """Exact membership check against a digest version's source_manifest_json."""
    manifest = _parse_json(manifest)
    if not isinstance(manifest, Mapping):
        return False

    facts_entry = manifest.get("facts")
    if isinstance(facts_entry, list):
        for item in facts_entry:
            if isinstance(item, Mapping) and item.get("id") == fact_id:
                return True
            if isinstance(item, str) and item == fact_id:
                return True
    elif isinstance(facts_entry, Mapping):
        if fact_id in facts_entry:
            return True

    fact_ids = manifest.get("fact_ids")
    if isinstance(fact_ids, list) and fact_id in fact_ids:
        return True

    edges = manifest.get("edges")
    if isinstance(edges, Mapping):
        for edge_key in ("from_facts", "produced"):
            edge_facts = edges.get(edge_key)
            if isinstance(edge_facts, list) and fact_id in edge_facts:
                return True

    return False


def _subgoal_references_fact(
    evidence_facts: Any,
    summary_basis: Any,
    fact_id: str,
) -> bool:
    """Exact membership check against a subgoal's evidence and summary basis."""
    evidence_facts = _parse_json(evidence_facts)
    summary_basis = _parse_json(summary_basis)
    if isinstance(evidence_facts, list) and fact_id in evidence_facts:
        return True
    if isinstance(summary_basis, Mapping):
        basis_facts = summary_basis.get("fact_ids")
        if isinstance(basis_facts, list) and fact_id in basis_facts:
            return True
    return False


def _outcome_finding_ids(finding_reviews: Any, summary: Any) -> set[str]:
    """Extract canonical string finding IDs referenced by a ProjectOutcome."""
    finding_reviews = _parse_json(finding_reviews)
    summary = _parse_json(summary)
    referenced: set[str] = set()
    if isinstance(finding_reviews, Mapping):
        for key, entry in finding_reviews.items():
            if key is not None and str(key) != "":
                referenced.add(str(key))
            if isinstance(entry, Mapping):
                fid = entry.get("finding_id")
                if fid is not None and str(fid) != "":
                    referenced.add(str(fid))
    elif isinstance(finding_reviews, list):
        for item in finding_reviews:
            if isinstance(item, Mapping):
                fid = item.get("finding_id")
                if fid is None:
                    fid = item.get("id")
                if fid is not None and str(fid) != "":
                    referenced.add(str(fid))
            elif isinstance(item, (int, str)) and str(item) != "":
                referenced.add(str(item))

    if isinstance(summary, Mapping):
        for key in ("finding_ids", "affected_finding_ids"):
            values = summary.get(key)
            if isinstance(values, list):
                for val in values:
                    if val is not None and str(val) != "":
                        referenced.add(str(val))
    return referenced


def _serialize_item(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "project_id": row["project_id"],
        "target_kind": row["target_kind"],
        "target_id": row["target_id"],
        "trigger_fact_id": row["trigger_fact_id"],
        "trigger_kind": row["trigger_kind"],
        "reason": row["reason"],
        "status": row["status"],
        "dedup_key": row["dedup_key"],
        "reviewer": row["reviewer"],
        "resolution": _parse_json(row["resolution_json"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def find_dependents_of_fact(
    conn,
    project_id: str,
    fact_id: str,
) -> set[tuple[str, str]]:
    """Return the exact set of ``(target_kind, target_id)`` tuples depending on ``fact_id``.

    Checks:
    1. ``investigation_finding_facts`` -> ``("finding", str(finding_id))``
    2. ``investigation_subgoals`` -> ``("subgoal", subgoal_id)``
    3. ``investigation_digest_versions`` -> ``("digest_version", version_id)``
    4. ``investigation_project_outcomes`` referencing any affected Finding ->
       ``("project_outcome", str(version))``

    Unaffected objects (including IDs that share a prefix) are strictly excluded.
    """
    _require_non_empty(project_id, "project_id", ascii_only=True)
    _require_non_empty(fact_id, "fact_id", ascii_only=True)

    dependents: set[tuple[str, str]] = set()

    # 1. Findings directly citing this Fact
    affected_finding_ids: set[str] = set()
    finding_rows = conn.execute(
        select(t.investigation_finding_facts.c.finding_id).where(
            t.investigation_finding_facts.c.project_id == project_id,
            t.investigation_finding_facts.c.fact_id == fact_id,
        )
    ).mappings()
    for row in finding_rows:
        fid = str(row["finding_id"])
        affected_finding_ids.add(fid)
        dependents.add((TARGET_FINDING, fid))

    # 2. SubGoals citing this Fact in evidence_facts_json (or summary_basis_json)
    subgoal_rows = conn.execute(
        select(
            t.investigation_subgoals.c.id,
            t.investigation_subgoals.c.evidence_facts_json,
            t.investigation_subgoals.c.summary_basis_json,
        ).where(t.investigation_subgoals.c.project_id == project_id)
    ).mappings()
    for row in subgoal_rows:
        if _subgoal_references_fact(
            row["evidence_facts_json"],
            row["summary_basis_json"],
            fact_id,
        ):
            dependents.add((TARGET_SUBGOAL, str(row["id"])))

    # 3. Digest versions whose source_manifest_json references this Fact
    digest_rows = conn.execute(
        select(
            t.investigation_digest_versions.c.version_id,
            t.investigation_digest_versions.c.source_manifest_json,
        ).where(t.investigation_digest_versions.c.project_id == project_id)
    ).mappings()
    for row in digest_rows:
        if _manifest_references_fact(row["source_manifest_json"], fact_id):
            dependents.add((TARGET_DIGEST_VERSION, str(row["version_id"])))

    # 4. ProjectOutcomes referencing any affected Finding
    if affected_finding_ids:
        outcome_rows = conn.execute(
            select(
                t.investigation_project_outcomes.c.version,
                t.investigation_project_outcomes.c.finding_reviews_json,
                t.investigation_project_outcomes.c.summary_json,
            ).where(t.investigation_project_outcomes.c.project_id == project_id)
        ).mappings()
        for row in outcome_rows:
            referenced = _outcome_finding_ids(
                row["finding_reviews_json"],
                row["summary_json"],
            )
            if referenced & affected_finding_ids:
                dependents.add((TARGET_PROJECT_OUTCOME, str(row["version"])))

    return dependents


def on_fact_changed(
    conn,
    project_id: str,
    fact_id: str,
    *,
    trigger_kind: str = "fact_withdrawn",
    reason: str = "",
) -> list[dict[str, Any]]:
    """Idempotently enqueue review items for all dependents of a changed Fact.

    Executes strictly within the caller's active database transaction so any
    subsequent rollback also rolls back queued review items. Re-running on the
    same `(project_id, fact_id, trigger_kind)` never creates duplicate rows.

    Returns the list of newly created review queue items.
    """
    _require_non_empty(project_id, "project_id", ascii_only=True)
    _require_non_empty(fact_id, "fact_id", ascii_only=True)
    _require_non_empty(trigger_kind, "trigger_kind", max_len=32, ascii_only=True)
    if not isinstance(reason, str):
        raise InvalidInput("reason must be a string")

    _lock_project_row(conn, project_id)

    dependents = sorted(find_dependents_of_fact(conn, project_id, fact_id))
    effective_reason = reason.strip() or f"Fact {fact_id} changed ({trigger_kind})"
    now = utc_now()
    created: list[dict[str, Any]] = []

    for target_kind, target_id in dependents:
        dedup_key = compute_dedup_key(
            project_id,
            target_kind,
            target_id,
            fact_id,
            trigger_kind,
        )
        existing = conn.execute(
            select(_QUEUE.c.id).where(
                _QUEUE.c.project_id == project_id,
                _QUEUE.c.dedup_key == dedup_key,
            )
        ).scalar_one_or_none()
        if existing is not None:
            continue

        item_id = f"rq_{dedup_key[:16]}"
        values = {
            "id": item_id,
            "project_id": project_id,
            "target_kind": target_kind,
            "target_id": target_id,
            "trigger_fact_id": fact_id,
            "trigger_kind": trigger_kind,
            "reason": effective_reason,
            "status": STATUS_PENDING,
            "dedup_key": dedup_key,
            "reviewer": None,
            "resolution_json": None,
            "created_at": now,
            "updated_at": now,
        }
        conn.execute(insert(_QUEUE).values(**values))

        row = (
            conn.execute(
                select(_QUEUE).where(
                    _QUEUE.c.project_id == project_id,
                    _QUEUE.c.dedup_key == dedup_key,
                )
            )
            .mappings()
            .one()
        )
        created.append(_serialize_item(row))

    return created


def list_review_queue(
    conn,
    project_id: str,
    *,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """List review queue items for ``project_id``, optionally filtered by ``status``."""
    _require_non_empty(project_id, "project_id", ascii_only=True)
    query = select(_QUEUE).where(_QUEUE.c.project_id == project_id)
    if status is not None:
        if status not in VALID_QUEUE_STATUSES:
            raise InvalidInput(
                f"invalid review queue status {status!r}; "
                f"expected one of {sorted(VALID_QUEUE_STATUSES)}"
            )
        query = query.where(_QUEUE.c.status == status)
    rows = conn.execute(query.order_by(_QUEUE.c.pk_id.asc())).mappings().all()
    return [_serialize_item(row) for row in rows]


def resolve_review_item(
    conn,
    project_id: str,
    item_id: str,
    *,
    reviewer: str,
    status: str = STATUS_REVIEWED,
    resolution: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Mark a review queue item as reviewed/dismissed/resolved with audit metadata."""
    _require_non_empty(project_id, "project_id", ascii_only=True)
    _require_non_empty(item_id, "item_id", ascii_only=True)
    _require_non_empty(reviewer, "reviewer", max_len=128)
    if status not in VALID_RESOLVE_STATUSES:
        raise InvalidInput(
            f"invalid resolve status {status!r}; "
            f"expected one of {sorted(VALID_RESOLVE_STATUSES)}"
        )
    if resolution is not None and not isinstance(resolution, dict):
        raise InvalidInput("resolution must be a dict or None")

    _lock_project_row(conn, project_id)

    existing = (
        conn.execute(
            select(_QUEUE).where(
                _QUEUE.c.project_id == project_id,
                _QUEUE.c.id == item_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if existing is None:
        raise ResourceMissing(
            f"Review queue item {item_id!r} not found in project {project_id!r}"
        )

    now = utc_now()
    conn.execute(
        update(_QUEUE)
        .where(_QUEUE.c.project_id == project_id, _QUEUE.c.id == item_id)
        .values(
            status=status,
            reviewer=reviewer,
            resolution_json=resolution,
            updated_at=now,
        )
    )
    updated = (
        conn.execute(
            select(_QUEUE).where(
                _QUEUE.c.project_id == project_id,
                _QUEUE.c.id == item_id,
            )
        )
        .mappings()
        .one()
    )
    return _serialize_item(updated)
