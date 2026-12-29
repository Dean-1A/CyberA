"""First-class Explicit Hypothesis Tree for Decide (P3-C2).

Backed by ``investigation_hypotheses``. Replaces blind string-title folding
(``repeated_directions``) with an explicit hypothesis tree tracking parent-child
refinements, linked Steps, disproof attempts (``method``/``result``/``fact_id``),
and confidence evolution.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import Field, ValidationError, model_validator
from sqlalchemy import insert, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, ResourceMissing, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import capability_flags
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.primitives import redact_text

HYPOTHESES = t.investigation_hypotheses
PROJECTS = t.investigation_projects

HYPOTHESIS_STATUSES = frozenset({"open", "testing", "confirmed", "refuted", "parked"})
OPEN_HYPOTHESIS_STATUSES = frozenset({"open", "testing"})
CLOSED_HYPOTHESIS_STATUSES = frozenset({"confirmed", "refuted", "parked"})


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
    """Lock the shared project row before sequential ID allocation or JSON RMW."""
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


def _parse_json_list(value: Any) -> list[Any]:
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return []
    return list(value) if isinstance(value, list) else []


def _require_ascii_id(value: str, field: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str):
        raise InvalidInput(f"{field} must be a non-empty ASCII string (<= {max_len} chars)")
    cleaned = value.strip()
    if (
        not cleaned
        or len(cleaned) > max_len
        or not cleaned.isascii()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise InvalidInput(
            f"{field} must be a non-empty printable ASCII string (<= {max_len} chars)"
        )
    return cleaned


def _dedup_preserve(items: list[str] | tuple[str, ...] | None) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items or ():
        text = str(item).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def _next_hypothesis_id(conn, project_id: str) -> str:
    existing_ids = conn.scalars(
        select(HYPOTHESES.c.id).where(HYPOTHESES.c.project_id == project_id)
    ).all()
    max_num = 0
    for hid in existing_ids:
        match = re.fullmatch(r"hyp(\d+)", str(hid))
        if match:
            max_num = max(max_num, int(match.group(1)))
    return f"hyp{max_num + 1:03d}"


def _public_hypothesis(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "goal_id": row["goal_id"],
        "parent_hypothesis_id": row.get("parent_hypothesis_id"),
        "title": row["title"],
        "statement": row["statement"],
        "status": row["status"],
        "confidence": int(row["confidence"]),
        "asset_ids": _parse_json_list(row.get("asset_ids_json")),
        "primitive_ids": _parse_json_list(row.get("primitive_ids_json")),
        "preconditions": _parse_json_list(row.get("preconditions_json")),
        "disproofs": _parse_json_list(row.get("disproofs_json")),
        "linked_step_ids": _parse_json_list(row.get("linked_step_ids_json")),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


def _validate_confidence(confidence: int) -> int:
    if isinstance(confidence, bool) or not isinstance(confidence, int):
        raise InvalidInput("confidence must be an integer between 0 and 100")
    if not 0 <= confidence <= 100:
        raise InvalidInput("confidence must be between 0 and 100")
    return confidence


def _normalize_disproof(entry: dict[str, Any], *, recorded_at: str) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise InvalidInput("add_disproof must be an object with method and result")
    method = redact_text(str(entry.get("method") or "").strip())
    result = redact_text(str(entry.get("result") or "").strip())
    fact_id_raw = entry.get("fact_id")
    fact_id = str(fact_id_raw).strip() if fact_id_raw is not None and str(fact_id_raw).strip() else None
    if not method:
        raise InvalidInput("disproof.method must be non-empty")
    if not result:
        raise InvalidInput("disproof.result must be non-empty")
    return {
        "method": method,
        "result": result,
        "fact_id": fact_id,
        "recorded_at": recorded_at,
    }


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


def create_hypothesis(
    conn,
    project_id: str,
    goal_id: str,
    *,
    title: str,
    statement: str,
    parent_hypothesis_id: str | None = None,
    asset_ids: list[str] | tuple[str, ...] = (),
    primitive_ids: list[str] | tuple[str, ...] = (),
    preconditions: list[str] | tuple[str, ...] = (),
    confidence: int = 50,
) -> dict[str, Any]:
    """Create a new Hypothesis node under ``goal_id`` with sequential ``hyp001`` IDs."""
    clean_project_id = _require_ascii_id(project_id, "project_id")
    clean_goal = _require_ascii_id(goal_id, "goal_id")
    clean_title = redact_text((title or "").strip())
    if not clean_title or len(clean_title) > 200:
        raise InvalidInput("hypothesis title must be 1..200 characters")
    clean_statement = redact_text((statement or "").strip())
    if not clean_statement:
        raise InvalidInput("hypothesis statement must be non-empty")
    valid_confidence = _validate_confidence(confidence)

    clean_parent: str | None = None
    if parent_hypothesis_id is not None and str(parent_hypothesis_id).strip():
        clean_parent = _require_ascii_id(
            str(parent_hypothesis_id), "parent_hypothesis_id"
        )

    _lock_project_row(conn, clean_project_id)

    if clean_parent is not None:
        parent_row = (
            conn.execute(
                select(HYPOTHESES).where(
                    HYPOTHESES.c.project_id == clean_project_id,
                    HYPOTHESES.c.id == clean_parent,
                )
            )
            .mappings()
            .one_or_none()
        )
        if parent_row is None:
            raise ResourceMissing(
                f"parent hypothesis '{clean_parent}' does not exist in this project"
            )
        if parent_row["goal_id"] != clean_goal:
            raise StateConflict(
                f"parent hypothesis '{clean_parent}' belongs to goal '{parent_row['goal_id']}', "
                f"not '{clean_goal}'"
            )

    clean_preconditions = [
        redact_text(item) for item in _dedup_preserve(list(preconditions))
    ]
    hypothesis_id = _next_hypothesis_id(conn, clean_project_id)
    now = utc_now()
    conn.execute(
        insert(HYPOTHESES).values(
            id=hypothesis_id,
            project_id=clean_project_id,
            goal_id=clean_goal,
            parent_hypothesis_id=clean_parent,
            title=clean_title,
            statement=clean_statement,
            status="open",
            confidence=valid_confidence,
            asset_ids_json=_dedup_preserve(list(asset_ids)),
            primitive_ids_json=_dedup_preserve(list(primitive_ids)),
            preconditions_json=clean_preconditions,
            disproofs_json=[],
            linked_step_ids_json=[],
            created_at=now,
            updated_at=now,
        )
    )
    stored = (
        conn.execute(
            select(HYPOTHESES).where(
                HYPOTHESES.c.project_id == clean_project_id,
                HYPOTHESES.c.id == hypothesis_id,
            )
        )
        .mappings()
        .one()
    )
    return _public_hypothesis(dict(stored))


def update_hypothesis(
    conn,
    project_id: str,
    hypothesis_id: str,
    *,
    status: str | None = None,
    confidence: int | None = None,
    add_disproof: dict[str, Any] | None = None,
    link_step_id: str | None = None,
    add_primitive_ids: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Update hypothesis status, confidence, disproof attempts, linked Steps, or primitives."""
    clean_project_id = _require_ascii_id(project_id, "project_id")
    clean_hypothesis_id = _require_ascii_id(hypothesis_id, "hypothesis_id")

    _lock_project_row(conn, clean_project_id)

    row = (
        conn.execute(
            select(HYPOTHESES).where(
                HYPOTHESES.c.project_id == clean_project_id,
                HYPOTHESES.c.id == clean_hypothesis_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise ResourceMissing(
            f"Hypothesis '{clean_hypothesis_id}' does not exist in this project"
        )

    now = utc_now()
    changes: dict[str, Any] = {"updated_at": now}

    if status is not None:
        if status not in HYPOTHESIS_STATUSES:
            raise InvalidInput(
                f"invalid hypothesis status '{status}'; expected one of {sorted(HYPOTHESIS_STATUSES)}"
            )
        changes["status"] = status

    if confidence is not None:
        changes["confidence"] = _validate_confidence(confidence)

    if add_disproof is not None:
        disproof = _normalize_disproof(add_disproof, recorded_at=now.isoformat())
        existing_disproofs = _parse_json_list(row.get("disproofs_json"))
        dup = any(
            d.get("method") == disproof["method"]
            and d.get("result") == disproof["result"]
            and d.get("fact_id") == disproof["fact_id"]
            for d in existing_disproofs
        )
        if not dup:
            existing_disproofs.append(disproof)
        changes["disproofs_json"] = existing_disproofs

    if link_step_id is not None:
        clean_step = str(link_step_id).strip()
        if not clean_step:
            raise InvalidInput("link_step_id must be non-empty")
        changes["linked_step_ids_json"] = _dedup_preserve(
            [*_parse_json_list(row.get("linked_step_ids_json")), clean_step]
        )

    if add_primitive_ids:
        changes["primitive_ids_json"] = _dedup_preserve(
            [*_parse_json_list(row.get("primitive_ids_json")), *list(add_primitive_ids)]
        )

    conn.execute(
        update(HYPOTHESES)
        .where(
            HYPOTHESES.c.project_id == clean_project_id,
            HYPOTHESES.c.id == clean_hypothesis_id,
        )
        .values(**changes)
    )
    updated = (
        conn.execute(
            select(HYPOTHESES).where(
                HYPOTHESES.c.project_id == clean_project_id,
                HYPOTHESES.c.id == clean_hypothesis_id,
            )
        )
        .mappings()
        .one()
    )
    return _public_hypothesis(dict(updated))


def list_hypotheses(
    conn,
    project_id: str,
    goal_id: str | None = None,
    *,
    include_closed: bool = True,
) -> list[dict[str, Any]]:
    """List hypotheses for a project (optionally filtered to a goal and/or open statuses)."""
    clean_project_id = _require_ascii_id(project_id, "project_id")
    stmt = (
        select(HYPOTHESES)
        .where(HYPOTHESES.c.project_id == clean_project_id)
        .order_by(HYPOTHESES.c.pk_id)
    )
    if goal_id is not None:
        clean_goal_id = _require_ascii_id(goal_id, "goal_id")
        stmt = stmt.where(HYPOTHESES.c.goal_id == clean_goal_id)
    if not include_closed:
        stmt = stmt.where(HYPOTHESES.c.status.in_(sorted(OPEN_HYPOTHESIS_STATUSES)))
    return [_public_hypothesis(dict(row)) for row in conn.execute(stmt).mappings()]


def build_hypothesis_tree_view(
    hypotheses: list[dict[str, Any]],
    goal_id: str | None = None,
) -> dict[str, Any]:
    """Assemble a structured hypothesis tree + open/refuted summary for Decide."""
    scoped = [
        h
        for h in hypotheses
        if goal_id is None or h.get("goal_id") in (None, goal_id)
    ]
    counts = {
        "total": len(scoped),
        "open": 0,
        "testing": 0,
        "confirmed": 0,
        "refuted": 0,
        "parked": 0,
    }
    nodes: dict[str, dict[str, Any]] = {}
    for hyp in scoped:
        st = hyp.get("status") or "open"
        if st in counts:
            counts[st] += 1
        nodes[hyp["id"]] = {
            "id": hyp["id"],
            "parent_hypothesis_id": hyp.get("parent_hypothesis_id"),
            "title": hyp.get("title"),
            "statement": hyp.get("statement"),
            "status": st,
            "confidence": int(hyp.get("confidence", 50)),
            "asset_ids": list(hyp.get("asset_ids") or []),
            "primitive_ids": list(hyp.get("primitive_ids") or []),
            "preconditions": list(hyp.get("preconditions") or []),
            "linked_step_ids": list(hyp.get("linked_step_ids") or []),
            "disproofs": list(hyp.get("disproofs") or []),
            "children": [],
        }

    roots: list[dict[str, Any]] = []
    for hyp in scoped:
        node = nodes[hyp["id"]]
        parent_id = hyp.get("parent_hypothesis_id")
        if parent_id and parent_id in nodes and parent_id != hyp["id"]:
            nodes[parent_id]["children"].append(node)
        else:
            roots.append(node)

    open_summary = [
        {
            "id": h["id"],
            "parent_hypothesis_id": h.get("parent_hypothesis_id"),
            "title": h.get("title"),
            "status": h.get("status"),
            "confidence": int(h.get("confidence", 50)),
            "primitive_ids": list(h.get("primitive_ids") or []),
            "linked_step_ids": list(h.get("linked_step_ids") or []),
            "disproof_count": len(h.get("disproofs") or []),
        }
        for h in scoped
        if h.get("status") in OPEN_HYPOTHESIS_STATUSES
    ]
    refuted_summary = [
        {
            "id": h["id"],
            "title": h.get("title"),
            "confidence": int(h.get("confidence", 50)),
            "linked_step_ids": list(h.get("linked_step_ids") or []),
            "disproofs": list(h.get("disproofs") or []),
        }
        for h in scoped
        if h.get("status") == "refuted"
    ]
    confirmed_summary = [
        {
            "id": h["id"],
            "title": h.get("title"),
            "confidence": int(h.get("confidence", 50)),
            "primitive_ids": list(h.get("primitive_ids") or []),
            "linked_step_ids": list(h.get("linked_step_ids") or []),
        }
        for h in scoped
        if h.get("status") == "confirmed"
    ]
    return {
        "goal_id": goal_id,
        "counts": counts,
        "roots": roots,
        "open_summary": open_summary,
        "refuted_summary": refuted_summary,
        "confirmed_summary": confirmed_summary,
    }


def hypothesis_tree_view(conn, project_id: str, goal_id: str) -> dict[str, Any]:
    """Read hypotheses for ``goal_id`` and return the structured Decide tree view."""
    items = list_hypotheses(conn, project_id, goal_id, include_closed=True)
    return build_hypothesis_tree_view(items, goal_id=goal_id)


# ---------------------------------------------------------------------------
# Live-tool specs & handlers
# ---------------------------------------------------------------------------


class DisproofInput(StrictModel):
    method: str = Field(min_length=1, max_length=500)
    result: str = Field(min_length=1, max_length=2000)
    fact_id: str | None = Field(default=None, min_length=1, max_length=128)


class UpsertHypothesisArguments(StrictModel):
    hypothesis_id: str | None = Field(default=None, min_length=1, max_length=128)
    title: str | None = Field(default=None, min_length=1, max_length=200)
    statement: str | None = Field(default=None, min_length=1, max_length=8000)
    parent_hypothesis_id: str | None = Field(default=None, min_length=1, max_length=128)
    asset_ids: list[str] = Field(default_factory=list, max_length=32)
    primitive_ids: list[str] = Field(default_factory=list, max_length=32)
    preconditions: list[str] = Field(default_factory=list, max_length=32)
    status: Literal["open", "testing", "confirmed", "refuted", "parked"] | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    add_disproof: DisproofInput | None = None
    link_step_id: str | None = Field(default=None, min_length=1, max_length=128)

    @model_validator(mode="after")
    def validate_create_or_update(self) -> UpsertHypothesisArguments:
        if self.hypothesis_id is None:
            if not (self.title or "").strip():
                raise ValueError("creating a hypothesis requires title")
            if not (self.statement or "").strip():
                raise ValueError("creating a hypothesis requires statement")
        return self


class ListHypothesesArguments(StrictModel):
    include_closed: bool = True
    view: Literal["tree", "list"] = "tree"


HYPOTHESIS_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "upsert_hypothesis",
        "description": (
            "Create a new security Hypothesis (omit hypothesis_id) or update an existing "
            "Hypothesis (pass hypothesis_id) to evolve status (open/testing/confirmed/"
            "refuted/parked), confidence (0-100), disproof attempts, linked Steps, or "
            "supporting Attack Primitives."
        ),
        "input_schema": UpsertHypothesisArguments.model_json_schema(),
    },
    {
        "name": "list_hypotheses",
        "description": (
            "Read the explicit Hypothesis Tree (or flat list) for the active Goal, "
            "including open, testing, confirmed, and refuted hypotheses with disproof history."
        ),
        "input_schema": ListHypothesesArguments.model_json_schema(),
    },
]


def handle_hypothesis_tool(
    conn,
    project_id: str,
    goal_id: str,
    tool_name: str,
    arguments: dict[str, Any] | None,
    *,
    project: Any = None,
) -> dict[str, Any]:
    """Dispatch ``upsert_hypothesis`` and ``list_hypotheses`` live-tool calls."""
    flags = _load_project_flags(conn, project_id, project=project)
    if not flags.get("hypothesis_tree", True):
        raise StateConflict("hypothesis_tree capability is disabled for this project")

    payload = arguments if isinstance(arguments, dict) else {}
    if tool_name == "upsert_hypothesis":
        try:
            args = UpsertHypothesisArguments.model_validate(payload)
        except ValidationError as exc:
            raise InvalidInput(f"invalid upsert_hypothesis arguments: {exc}") from exc
        if args.hypothesis_id is None:
            created = create_hypothesis(
                conn,
                project_id,
                goal_id,
                title=args.title or "",
                statement=args.statement or "",
                parent_hypothesis_id=args.parent_hypothesis_id,
                asset_ids=args.asset_ids,
                primitive_ids=args.primitive_ids,
                preconditions=args.preconditions,
                confidence=50 if args.confidence is None else args.confidence,
            )
            if (
                args.status is not None
                or args.add_disproof is not None
                or args.link_step_id is not None
            ):
                created = update_hypothesis(
                    conn,
                    project_id,
                    created["id"],
                    status=args.status,
                    add_disproof=args.add_disproof.model_dump()
                    if args.add_disproof is not None
                    else None,
                    link_step_id=args.link_step_id,
                )
            return {"hypothesis": created, "created": True}

        updated = update_hypothesis(
            conn,
            project_id,
            args.hypothesis_id,
            status=args.status,
            confidence=args.confidence,
            add_disproof=args.add_disproof.model_dump()
            if args.add_disproof is not None
            else None,
            link_step_id=args.link_step_id,
            add_primitive_ids=args.primitive_ids,
        )
        return {"hypothesis": updated, "created": False}

    if tool_name == "list_hypotheses":
        try:
            args = ListHypothesesArguments.model_validate(payload)
        except ValidationError as exc:
            raise InvalidInput(f"invalid list_hypotheses arguments: {exc}") from exc
        if args.view == "tree":
            items = list_hypotheses(
                conn, project_id, goal_id, include_closed=args.include_closed
            )
            return build_hypothesis_tree_view(items, goal_id=goal_id)
        items = list_hypotheses(
            conn, project_id, goal_id, include_closed=args.include_closed
        )
        return {"hypotheses": items, "total": len(items)}

    raise InvalidInput(f"unknown hypothesis tool: {tool_name}")
