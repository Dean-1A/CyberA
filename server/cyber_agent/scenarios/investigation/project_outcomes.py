"""Versioned immutable ProjectOutcome snapshots & orthogonal review/retest state machine.

Every project completion, reopen+re-completion, evidence inspection, human review
decision, and retest update appends a new monotonic `ProjectOutcome` version in
`investigation_project_outcomes` linked via `parent_version = version - 1`.
Prior versions are never mutated or overwritten.

Each finding entry in `finding_reviews_json` tracks three strictly orthogonal
dimensions so machine verification, human confirmation, and remediation retesting
never overwrite one another:
  1. `machine_reproduced` (+ `machine_reproduced_at`, `skeptic_verdict`)
  2. `human_review` (evidence-first gated review status & audit trail)
  3. `retest` (post-fix verification status & retest run reference)
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any

from sqlalchemy import func, insert, select
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, ResourceMissing, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now

_OUTCOMES = t.investigation_project_outcomes
_FINDINGS = t.security_findings

HUMAN_REVIEW_STATUSES = frozenset(
    {"pending", "confirmed", "rejected", "needs_more_evidence"}
)
RETEST_ALL_STATUSES = frozenset(
    {"not_retested", "resolved", "still_present", "inconclusive"}
)
RETEST_RECORDABLE_STATUSES = frozenset({"resolved", "still_present", "inconclusive"})


class OutcomeValidationError(InvalidInput, ValueError):
    """Raised when outcome snapshot or review/retest arguments are invalid."""


class EvidenceNotViewedError(StateConflict, ValueError):
    """Raised when human review is submitted before raw evidence has been viewed."""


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
    """Acquire the shared project row lock before version allocation or RMW."""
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


def _parse_json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return {}
    return copy.deepcopy(value) if isinstance(value, dict) else {}


def _require_str(
    value: Any, field: str, *, max_len: int = 128, ascii_only: bool = False
) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise OutcomeValidationError(
            f"{field} must be a non-empty string (<= {max_len} chars)"
        )
    if ascii_only and (
        not value.isascii() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise OutcomeValidationError(
            f"{field} must be a printable ASCII string (<= {max_len} chars)"
        )
    return value


def _validate_finding_exists(
    conn,
    project_id: str,
    key: str,
    existing_reviews: Mapping[str, Any],
) -> None:
    """Ensure ``finding_id`` exists in ``security_findings`` for ``project_id`` when available."""
    try:
        if key.isdigit():
            found = conn.execute(
                select(_FINDINGS.c.id).where(
                    _FINDINGS.c.project_id == project_id,
                    _FINDINGS.c.id == int(key),
                )
            ).scalar_one_or_none()
            if found is not None:
                return
        has_any_finding = (
            conn.execute(
                select(_FINDINGS.c.id)
                .where(_FINDINGS.c.project_id == project_id)
                .limit(1)
            ).first()
            is not None
        )
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        return

    if has_any_finding or key not in existing_reviews:
        raise ResourceMissing(
            f"Finding {key!r} not found in project {project_id!r}"
        )


def _normalize_finding_key(finding_id: int | str) -> str:
    if isinstance(finding_id, bool):
        raise OutcomeValidationError("finding_id must be an int or non-empty string")
    if isinstance(finding_id, int):
        if finding_id < 1:
            raise OutcomeValidationError("finding_id integer must be >= 1")
        return str(finding_id)
    if isinstance(finding_id, str) and finding_id.strip():
        return finding_id.strip()
    raise OutcomeValidationError("finding_id must be an int or non-empty string")


def default_finding_review(
    finding_id: int | str | None = None,
    *,
    machine_reproduced: bool = False,
    machine_reproduced_at: str | None = None,
    skeptic_verdict: str | None = None,
) -> dict[str, Any]:
    """Build a canonical finding review record with all three orthogonal dimensions."""
    entry: dict[str, Any] = {
        "machine_reproduced": bool(machine_reproduced),
        "machine_reproduced_at": machine_reproduced_at,
        "skeptic_verdict": skeptic_verdict,
        "human_review": {
            "status": "pending",
            "evidence_viewed_first": False,
            "evidence_viewed_at": None,
            "reviewer": None,
            "note": None,
            "decided_at": None,
        },
        "retest": {
            "status": "not_retested",
            "retest_run_id": None,
            "updated_at": None,
            "note": None,
        },
    }
    if finding_id is not None:
        entry["finding_id"] = _normalize_finding_key(finding_id)
    return entry


def _normalize_finding_entry(key: str, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise OutcomeValidationError(
            f"finding_reviews entry for {key!r} must be a mapping"
        )
    entry = default_finding_review(
        key,
        machine_reproduced=bool(raw.get("machine_reproduced", False)),
        machine_reproduced_at=raw.get("machine_reproduced_at"),
        skeptic_verdict=raw.get("skeptic_verdict"),
    )

    raw_human = raw.get("human_review")
    if raw_human is not None:
        if not isinstance(raw_human, Mapping):
            raise OutcomeValidationError(
                f"human_review for finding {key!r} must be a mapping"
            )
        status = raw_human.get("status", "pending")
        if status not in HUMAN_REVIEW_STATUSES:
            raise OutcomeValidationError(
                f"invalid human_review status {status!r}; "
                f"expected one of {sorted(HUMAN_REVIEW_STATUSES)}"
            )
        entry["human_review"] = {
            "status": status,
            "evidence_viewed_first": bool(
                raw_human.get("evidence_viewed_first", False)
            ),
            "evidence_viewed_at": raw_human.get("evidence_viewed_at"),
            "reviewer": raw_human.get("reviewer"),
            "note": raw_human.get("note"),
            "decided_at": raw_human.get("decided_at"),
        }

    raw_retest = raw.get("retest")
    if raw_retest is not None:
        if not isinstance(raw_retest, Mapping):
            raise OutcomeValidationError(
                f"retest for finding {key!r} must be a mapping"
            )
        retest_status = raw_retest.get("status", "not_retested")
        if retest_status not in RETEST_ALL_STATUSES:
            raise OutcomeValidationError(
                f"invalid retest status {retest_status!r}; "
                f"expected one of {sorted(RETEST_ALL_STATUSES)}"
            )
        entry["retest"] = {
            "status": retest_status,
            "retest_run_id": raw_retest.get("retest_run_id"),
            "updated_at": raw_retest.get("updated_at"),
            "note": raw_retest.get("note"),
        }

    return entry


def _normalize_finding_reviews(
    finding_reviews: Mapping[Any, Any] | list[Mapping[str, Any]] | None,
) -> dict[str, dict[str, Any]]:
    if finding_reviews is None:
        return {}
    normalized: dict[str, dict[str, Any]] = {}
    if isinstance(finding_reviews, Mapping):
        for raw_key, raw_entry in finding_reviews.items():
            key = _normalize_finding_key(raw_key)
            normalized[key] = _normalize_finding_entry(key, raw_entry)
        return normalized
    if isinstance(finding_reviews, list):
        for raw_entry in finding_reviews:
            if not isinstance(raw_entry, Mapping) or "finding_id" not in raw_entry:
                raise OutcomeValidationError(
                    "list elements in finding_reviews must be dicts with 'finding_id'"
                )
            key = _normalize_finding_key(raw_entry["finding_id"])
            normalized[key] = _normalize_finding_entry(key, raw_entry)
        return normalized
    raise OutcomeValidationError(
        "finding_reviews must be a mapping, list of dicts, or None"
    )


def _serialize_outcome(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "project_id": row["project_id"],
        "version": row["version"],
        "parent_version": row["parent_version"],
        "run_status": row["run_status"],
        "goal_outcome": row["goal_outcome"],
        "summary": _parse_json_dict(row["summary_json"]),
        "finding_reviews": _parse_json_dict(row["finding_reviews_json"]),
        "reason": row["reason"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
    }


def _require_latest_outcome(conn, project_id: str) -> dict[str, Any]:
    latest = get_outcome(conn, project_id, version=None)
    if latest is None:
        raise ResourceMissing(
            f"No ProjectOutcome snapshot exists for project {project_id!r}"
        )
    return latest


def create_outcome_snapshot(
    conn,
    project_id: str,
    *,
    run_status: str,
    goal_outcome: str,
    summary: dict[str, Any],
    finding_reviews: Mapping[Any, Any] | list[Mapping[str, Any]] | None = None,
    reason: str = "completion",
    created_by: str = "system",
) -> dict[str, Any]:
    """Append a new immutable, monotonically versioned ProjectOutcome snapshot.

    Allocates `version = current_max + 1` and sets `parent_version = version - 1`
    (or `None` for V1). Existing versions are never modified.
    """
    _require_str(project_id, "project_id", ascii_only=True)
    _require_str(run_status, "run_status", max_len=32, ascii_only=True)
    _require_str(goal_outcome, "goal_outcome", max_len=64, ascii_only=True)
    _require_str(created_by, "created_by", max_len=128)
    if not isinstance(summary, dict):
        raise OutcomeValidationError("summary must be a dict")
    if reason is not None and not isinstance(reason, str):
        raise OutcomeValidationError("reason must be a string or None")

    normalized_reviews = _normalize_finding_reviews(finding_reviews)

    _lock_project_row(conn, project_id)

    current_max = int(
        conn.scalar(
            select(func.coalesce(func.max(_OUTCOMES.c.version), 0)).where(
                _OUTCOMES.c.project_id == project_id
            )
        )
        or 0
    )
    next_version = current_max + 1
    parent_version = current_max if current_max > 0 else None
    now = utc_now()

    conn.execute(
        insert(_OUTCOMES).values(
            project_id=project_id,
            version=next_version,
            run_status=run_status,
            goal_outcome=goal_outcome,
            summary_json=copy.deepcopy(summary),
            finding_reviews_json=normalized_reviews,
            parent_version=parent_version,
            reason=reason,
            created_by=created_by,
            created_at=now,
        )
    )
    row = (
        conn.execute(
            select(_OUTCOMES).where(
                _OUTCOMES.c.project_id == project_id,
                _OUTCOMES.c.version == next_version,
            )
        )
        .mappings()
        .one()
    )
    return _serialize_outcome(row)


def list_outcomes(conn, project_id: str) -> list[dict[str, Any]]:
    """Return all ProjectOutcome snapshots for ``project_id`` ordered by version ascending."""
    _require_str(project_id, "project_id", ascii_only=True)
    rows = (
        conn.execute(
            select(_OUTCOMES)
            .where(_OUTCOMES.c.project_id == project_id)
            .order_by(_OUTCOMES.c.version.asc())
        )
        .mappings()
        .all()
    )
    return [_serialize_outcome(row) for row in rows]


def get_outcome(
    conn,
    project_id: str,
    version: int | None = None,
) -> dict[str, Any] | None:
    """Return a specific ProjectOutcome version or the latest version when ``version`` is None."""
    _require_str(project_id, "project_id", ascii_only=True)
    query = select(_OUTCOMES).where(_OUTCOMES.c.project_id == project_id)
    if version is None:
        query = query.order_by(_OUTCOMES.c.version.desc()).limit(1)
    else:
        if type(version) is not int or version < 1:
            raise OutcomeValidationError("version must be a positive integer or None")
        query = query.where(_OUTCOMES.c.version == version)
    row = conn.execute(query).mappings().one_or_none()
    return _serialize_outcome(row) if row is not None else None


def mark_evidence_viewed(
    conn,
    project_id: str,
    finding_id: int | str,
    *,
    viewer: str,
) -> dict[str, Any]:
    """Record that a human reviewer inspected raw evidence for ``finding_id`` first.

    Appends a new immutable ProjectOutcome version so the evidence inspection
    timestamp is preserved in audit history without mutating prior snapshots.
    """
    _require_str(project_id, "project_id", ascii_only=True)
    _require_str(viewer, "viewer", max_len=128)
    key = _normalize_finding_key(finding_id)
    _lock_project_row(conn, project_id)
    latest = _require_latest_outcome(conn, project_id)

    reviews = copy.deepcopy(latest["finding_reviews"])
    _validate_finding_exists(conn, project_id, key, reviews)
    entry = reviews.get(key)
    if entry is None:
        entry = default_finding_review(key)
        reviews[key] = entry

    now_iso = utc_now().isoformat()
    entry["human_review"]["evidence_viewed_first"] = True
    entry["human_review"]["evidence_viewed_at"] = now_iso

    return create_outcome_snapshot(
        conn,
        project_id,
        run_status=latest["run_status"],
        goal_outcome=latest["goal_outcome"],
        summary=latest["summary"],
        finding_reviews=reviews,
        reason=f"evidence_viewed:finding={key}",
        created_by=viewer,
    )


def record_human_review(
    conn,
    project_id: str,
    finding_id: int | str,
    *,
    reviewer: str,
    status: str,
    note: str = "",
    require_evidence_first: bool = True,
) -> dict[str, Any]:
    """Record a human review decision and append a new immutable ProjectOutcome version.

    When ``require_evidence_first`` is True (default), refuses the decision with
    ``EvidenceNotViewedError`` unless raw evidence for ``finding_id`` was marked
    as viewed first. Leaves ``machine_reproduced`` and ``retest`` untouched.
    """
    _require_str(project_id, "project_id", ascii_only=True)
    _require_str(reviewer, "reviewer", max_len=128)
    key = _normalize_finding_key(finding_id)
    if status not in HUMAN_REVIEW_STATUSES:
        raise OutcomeValidationError(
            f"invalid human_review status {status!r}; "
            f"expected one of {sorted(HUMAN_REVIEW_STATUSES)}"
        )
    if not isinstance(note, str):
        raise OutcomeValidationError("note must be a string")

    _lock_project_row(conn, project_id)
    latest = _require_latest_outcome(conn, project_id)
    reviews = copy.deepcopy(latest["finding_reviews"])
    _validate_finding_exists(conn, project_id, key, reviews)
    entry = reviews.get(key)
    if entry is None:
        entry = default_finding_review(key)
        reviews[key] = entry

    if require_evidence_first and not entry["human_review"].get(
        "evidence_viewed_first", False
    ):
        raise EvidenceNotViewedError(
            f"Human review for finding {key!r} requires inspecting raw evidence first "
            "(call mark_evidence_viewed before recording a decision)"
        )

    now_iso = utc_now().isoformat()
    entry["human_review"]["status"] = status
    entry["human_review"]["reviewer"] = reviewer
    entry["human_review"]["note"] = note
    entry["human_review"]["decided_at"] = now_iso

    return create_outcome_snapshot(
        conn,
        project_id,
        run_status=latest["run_status"],
        goal_outcome=latest["goal_outcome"],
        summary=latest["summary"],
        finding_reviews=reviews,
        reason=f"human_review:finding={key}:status={status}",
        created_by=reviewer,
    )


def record_retest_status(
    conn,
    project_id: str,
    finding_id: int | str,
    *,
    status: str,
    retest_run_id: str | None = None,
    note: str = "",
    updated_by: str = "operator",
) -> dict[str, Any]:
    """Record a remediation retest verdict and append a new ProjectOutcome version.

    Validates ``status`` in ``("resolved", "still_present", "inconclusive")`` and
    preserves prior ``machine_reproduced`` and ``human_review`` verdicts verbatim.
    """
    _require_str(project_id, "project_id", ascii_only=True)
    _require_str(updated_by, "updated_by", max_len=128)
    key = _normalize_finding_key(finding_id)
    if status not in RETEST_RECORDABLE_STATUSES:
        raise OutcomeValidationError(
            f"invalid retest status {status!r}; "
            f"expected one of {sorted(RETEST_RECORDABLE_STATUSES)}"
        )
    if retest_run_id is not None and not isinstance(retest_run_id, str):
        raise OutcomeValidationError("retest_run_id must be a string or None")
    if not isinstance(note, str):
        raise OutcomeValidationError("note must be a string")

    _lock_project_row(conn, project_id)
    latest = _require_latest_outcome(conn, project_id)
    reviews = copy.deepcopy(latest["finding_reviews"])
    _validate_finding_exists(conn, project_id, key, reviews)
    entry = reviews.get(key)
    if entry is None:
        entry = default_finding_review(key)
        reviews[key] = entry

    now_iso = utc_now().isoformat()
    entry["retest"]["status"] = status
    entry["retest"]["retest_run_id"] = retest_run_id
    entry["retest"]["updated_at"] = now_iso
    entry["retest"]["note"] = note

    return create_outcome_snapshot(
        conn,
        project_id,
        run_status=latest["run_status"],
        goal_outcome=latest["goal_outcome"],
        summary=latest["summary"],
        finding_reviews=reviews,
        reason=f"retest:finding={key}:status={status}",
        created_by=updated_by,
    )


def record_machine_reproduction(
    conn,
    project_id: str,
    finding_id: int | str,
    *,
    reproduced: bool,
    skeptic_verdict: str | None = None,
    updated_by: str = "skeptic",
) -> dict[str, Any]:
    """Record machine reproduction result on a new immutable outcome version.

    Leaves ``human_review`` and ``retest`` dimensions strictly untouched.
    """
    _require_str(project_id, "project_id", ascii_only=True)
    _require_str(updated_by, "updated_by", max_len=128)
    key = _normalize_finding_key(finding_id)
    if not isinstance(reproduced, bool):
        raise OutcomeValidationError("reproduced must be a bool")
    if skeptic_verdict is not None and not isinstance(skeptic_verdict, str):
        raise OutcomeValidationError("skeptic_verdict must be a string or None")

    _lock_project_row(conn, project_id)
    latest = _require_latest_outcome(conn, project_id)
    reviews = copy.deepcopy(latest["finding_reviews"])
    _validate_finding_exists(conn, project_id, key, reviews)
    entry = reviews.get(key)
    if entry is None:
        entry = default_finding_review(key)
        reviews[key] = entry

    entry["machine_reproduced"] = reproduced
    entry["machine_reproduced_at"] = utc_now().isoformat()
    entry["skeptic_verdict"] = skeptic_verdict

    return create_outcome_snapshot(
        conn,
        project_id,
        run_status=latest["run_status"],
        goal_outcome=latest["goal_outcome"],
        summary=latest["summary"],
        finding_reviews=reviews,
        reason=f"machine_reproduction:finding={key}:reproduced={reproduced}",
        created_by=updated_by,
    )
