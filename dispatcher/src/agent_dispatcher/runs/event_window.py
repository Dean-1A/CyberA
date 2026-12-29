"""Read and search the persisted, redacted event stream in database insertion order."""

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select

from agent_dispatcher.persistence import agent_run_events, agent_runs
from agent_dispatcher.runs.rows import DispatcherNotFound


class EventWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_ids: list[str] = Field(min_length=1, max_length=1000)
    direction: Literal["older", "newer"] = "older"
    anchor: int | None = Field(default=None, ge=1)
    snapshot: int | None = Field(default=None, ge=0)
    limit: int = Field(default=20, ge=1, le=100)
    event_id: int | None = Field(default=None, ge=1)
    offset: int = Field(default=0, ge=0)
    exclude_kinds: list[str] = Field(default_factory=list, max_length=16)


class EventSearch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_ids: list[str] = Field(min_length=1, max_length=1000)
    query: str = Field(min_length=2, max_length=200)
    limit: int = Field(default=10, ge=1, le=20)
    exclude_kinds: list[str] = Field(default_factory=list, max_length=16)


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _snippet(text: str, query: str, *, radius: int = 120) -> str:
    if not text:
        return ""
    pos = text.casefold().find(query.casefold())
    if pos < 0:
        end = radius * 2
        return text[:end] + ("…" if len(text) > end else "")
    start = max(0, pos - radius)
    end = min(len(text), pos + len(query) + radius)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) else ""
    return f"{prefix}{text[start:end]}{suffix}"


def _visible_conditions(namespace, client_id, run_ids, exclude_kinds):
    events = agent_run_events.c
    owned = select(agent_runs.c.id).where(
        agent_runs.c.namespace == namespace,
        agent_runs.c.client_id == client_id,
        agent_runs.c.id.in_(run_ids),
    )
    conditions = [events.run_id.in_(owned)]
    if exclude_kinds:
        conditions.append(events.kind.notin_(exclude_kinds))
    return conditions


def read_window(conn, namespace, client_id, req):
    events = agent_run_events.c
    visible = _visible_conditions(
        namespace, client_id, req.run_ids, req.exclude_kinds
    )
    if req.event_id is not None:
        chunk = 4096
        row = (
            conn.execute(
                select(
                    events.run_id,
                    events.attempt,
                    events.kind,
                    func.substr(events.content, req.offset + 1, chunk + 1).label(
                        "text"
                    ),
                ).where(*visible, events.id == req.event_id)
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise DispatcherNotFound("event does not exist in this work")
        return {
            "event_id": req.event_id,
            "run_id": row["run_id"],
            "attempt": row["attempt"],
            "kind": row["kind"],
            "offset": req.offset,
            "content": row["text"][:chunk],
            "next_offset": req.offset + chunk if len(row["text"]) > chunk else None,
        }

    high = req.snapshot
    if high is None:
        high = conn.scalar(select(func.max(events.id)).where(*visible)) or 0
    scope = (*visible, events.id <= high)
    newer = req.direction == "newer"
    query = select(
        events.id,
        events.run_id,
        events.attempt,
        events.seq,
        events.kind,
        events.tool_name,
        events.recorded_at,
        events.is_error,
        func.substr(events.content, 1, 1025).label("text"),
    ).where(*scope)
    if req.anchor is not None:
        query = query.where(events.id > req.anchor if newer else events.id < req.anchor)
    rows = conn.execute(
        query.order_by(events.id if newer else events.id.desc()).limit(req.limit)
    )
    page = []
    used = 0
    for row in rows.mappings():
        item = dict(row)
        content = item.pop("text")
        item.update(
            content=content[:1024], next_offset=1024 if len(content) > 1024 else None
        )
        cost = len(json.dumps(item, ensure_ascii=False, default=str).encode()) + 2
        if page and used + cost > 48 * 1024:
            break
        used += cost
        page.append(item)
    if not newer:
        page.reverse()

    def exists(condition):
        return (
            conn.scalar(select(events.id).where(*scope, condition).limit(1)) is not None
        )

    return {
        "events": page,
        "snapshot": high,
        "older": page[0]["id"] if page and exists(events.id < page[0]["id"]) else None,
        "newer": page[-1]["id"]
        if page and exists(events.id > page[-1]["id"])
        else None,
    }


def search_events(conn, namespace, client_id, req):
    events = agent_run_events.c
    visible = _visible_conditions(
        namespace, client_id, req.run_ids, req.exclude_kinds
    )
    needle = f"%{_escape_like(req.query.casefold())}%"
    matched = or_(
        func.lower(events.content).like(needle, escape="\\"),
        func.lower(func.coalesce(events.tool_name, "")).like(needle, escape="\\"),
    )
    rows = conn.execute(
        select(
            events.id,
            events.run_id,
            events.attempt,
            events.seq,
            events.kind,
            events.tool_name,
            events.recorded_at,
            events.is_error,
            events.content,
        )
        .where(*visible, matched)
        .order_by(events.id.desc())
        .limit(req.limit)
    )
    matches = []
    used = 0
    for row in rows.mappings():
        content = row["content"] or ""
        item = {
            "id": row["id"],
            "run_id": row["run_id"],
            "attempt": row["attempt"],
            "seq": row["seq"],
            "kind": row["kind"],
            "tool_name": row["tool_name"],
            "recorded_at": row["recorded_at"],
            "is_error": row["is_error"],
            "snippet": _snippet(content, req.query),
            "content_length": len(content),
        }
        cost = len(json.dumps(item, ensure_ascii=False, default=str).encode()) + 2
        if matches and used + cost > 32 * 1024:
            break
        used += cost
        matches.append(item)
    return {"matches": matches, "query": req.query}
