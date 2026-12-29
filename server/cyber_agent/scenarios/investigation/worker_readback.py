"""Locate a Worker's preserved work under the calling Decide's project and Goal."""

import hashlib
import hmac
import json

from sqlalchemy import select

from cyber_agent.persistence.tables import project_runs
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.kinds import (
    CONCLUDE_KINDS,
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
    EXECUTE_KINDS,
)

SIBLING_EXCLUDED_KINDS = ["think"]


def _step_runs(conn, project_id, goal_id, step_ids, *, only_run_id=None):
    if not step_ids:
        return []
    query = (
        select(
            project_runs.c.run_id,
            project_runs.c.work_ref,
            project_runs.c.context_json,
            project_runs.c.status,
        )
        .where(
            project_runs.c.project_id == project_id,
            project_runs.c.work_ref.in_(step_ids),
            project_runs.c.task_kind.in_([EXECUTE, EXECUTE_CONCLUDE]),
        )
        .order_by(project_runs.c.created_at, project_runs.c.run_id)
    )
    if only_run_id:
        query = query.where(project_runs.c.run_id == only_run_id)
    return [
        (rid, work_ref, status)
        for rid, work_ref, context, status in conn.execute(query)
        if (context or {}).get("goal_id") == goal_id
    ]


def _step_note(conn, project_id, step):
    """The conclusion claim (if the Step closed with one) or its checkpoint."""
    execution = step["execution_json"] or {}
    note = execution.get("checkpoint")
    final_fact = step.get("to_fact_id")
    final = bool(
        step["concluded_at"]
        and not execution.get("abandoned")
        and (execution.get("outcome") == "completed" or final_fact)
    )
    if final and not note and final_fact and final_fact not in {"origin", "goal"}:
        note = conn.scalar(
            select(repo.facts.c.claim).where(
                repo.facts.c.project_id == project_id, repo.facts.c.id == final_fact
            )
        )
    return note, final


def list_siblings(conn, project, caller, args):
    """Read-only: closed sibling Steps of the caller's Goal, newest first.

    Workers stay confined to their own Step, but an error snippet or hidden
    parameter a neighbour already saw — and never turned into a Fact — is worth
    reusing. Own Step and other Goals are excluded;
    this never surfaces live-worker control or raw event streams.
    """
    if caller.task_kind not in EXECUTE_KINDS | CONCLUDE_KINDS:
        raise repo.SolvingConflict("only an executor may list sibling Steps")
    goal_id = caller.context["goal_id"]
    limit = min(max(int(args.get("limit", 10)), 1), 20)
    intents = repo.intents
    query = (
        select(intents)
        .where(
            intents.c.project_id == project.id,
            intents.c.goal_id == goal_id,
            intents.c.concluded_at.isnot(None),
            intents.c.id != caller.work_ref,
        )
        .order_by(intents.c.concluded_at.desc(), intents.c.pk_id.desc())
        .limit(limit)
    )
    steps = []
    for step in conn.execute(query).mappings():
        note, final = _step_note(conn, project.id, dict(step))
        entry = {
            "step_id": step["id"],
            "title": step["title"],
            "outcome": (step["execution_json"] or {}).get("outcome"),
            "note_kind": ("conclusion" if final else "checkpoint") if note else "none",
            "produced_fact_id": step["to_fact_id"]
            if step["to_fact_id"] not in {"origin", "goal"}
            else None,
        }
        if note and len(json.dumps(note, ensure_ascii=False).encode()) <= 20_000:
            entry["note"] = note
        elif note:
            entry["details"] = {"tool": "get_node", "kind": "step", "id": step["id"]}
        steps.append(entry)
    return {"goal_id": goal_id, "steps": steps}


SEARCH_RUN_LIMIT = 1000


def locate_sibling_search(conn, project, caller, args):
    """Resolve closed sibling Steps and their Run IDs for cross-worker trace search."""
    if caller.task_kind not in EXECUTE_KINDS | CONCLUDE_KINDS:
        raise repo.SolvingConflict("only an executor may search sibling traces")
    goal_id = caller.context["goal_id"]
    intents = repo.intents
    rows = conn.execute(
        select(intents.c.id, intents.c.title)
        .where(
            intents.c.project_id == project.id,
            intents.c.goal_id == goal_id,
            intents.c.concluded_at.isnot(None),
            intents.c.id != caller.work_ref,
        )
        .order_by(intents.c.concluded_at.desc(), intents.c.pk_id.desc())
        .limit(200)
    ).mappings()
    titles = {row["id"]: row["title"] for row in rows}
    if not titles:
        return goal_id, {}, []
    # Keep the newest Runs: the Dispatcher's search accepts at most
    # SEARCH_RUN_LIMIT run ids per request (event_window.py).
    runs = _step_runs(conn, project.id, goal_id, list(titles))[-SEARCH_RUN_LIMIT:]
    run_map = {
        rid: {"step_id": work_ref, "title": titles[work_ref]}
        for rid, work_ref, _ in runs
    }
    return goal_id, run_map, list(run_map)


def search_siblings(client, located, args):
    goal_id, run_map, run_ids = located
    query = args["query"]
    limit = min(max(int(args.get("limit", 10)), 1), 20)
    if not run_ids:
        return {"goal_id": goal_id, "query": query, "matches": []}
    payload = client.event_search(
        run_ids,
        query=query,
        limit=limit,
        exclude_kinds=list(SIBLING_EXCLUDED_KINDS),
    )
    matches = []
    for item in payload.get("matches") or []:
        meta = run_map.get(item.get("run_id"))
        if not meta:
            continue
        matches.append(
            {
                "step_id": meta["step_id"],
                "title": meta["title"],
                "event_id": item["id"],
                "kind": item["kind"],
                "tool_name": item.get("tool_name"),
                "is_error": item.get("is_error"),
                "recorded_at": item.get("recorded_at"),
                "snippet": item.get("snippet", ""),
                "content_length": item.get("content_length", 0),
            }
        )
    return {"goal_id": goal_id, "query": query, "matches": matches}


def locate_sibling_step(conn, project, caller, args):
    """Locate one closed sibling Step's trace for read-only executor drill-down."""
    if caller.task_kind not in EXECUTE_KINDS | CONCLUDE_KINDS:
        raise repo.SolvingConflict("only an executor may read a sibling trace")
    goal_id = caller.context["goal_id"]
    step_id = args["step_id"]
    if step_id == caller.work_ref:
        raise repo.SolvingConflict("cannot read own Step via sibling trace")
    step = repo.record(conn, repo.intents, project.id, step_id)
    if step["goal_id"] != goal_id:
        raise repo.SolvingConflict("Step is outside this Goal")
    if not step["concluded_at"]:
        raise repo.SolvingConflict("sibling Step is not closed yet")
    runs = _step_runs(conn, project.id, goal_id, [step_id])
    execution = step["execution_json"] or {}
    note, final = _step_note(conn, project.id, step)
    result = {
        "step_id": step_id,
        "title": step.get("title"),
        "status": "closed",
        "outcome": execution.get("outcome"),
        "note_kind": ("conclusion" if final else "checkpoint") if note else "none",
    }
    if note:
        if len(json.dumps(note, ensure_ascii=False).encode()) <= 20_000:
            result["note"] = note
        else:
            result["details"] = {"tool": "get_node", "kind": "step", "id": step_id}
    return result, [rid for rid, _, _ in runs], (project.id, goal_id, step_id)


def locate(conn, project, caller, args):
    if caller.task_kind != DECIDE:
        raise repo.SolvingConflict("only Decide may read worker output")
    goal_id = caller.context["goal_id"]
    step_id = args["step_id"]
    step = repo.record(conn, repo.intents, project.id, step_id)
    if step["goal_id"] != goal_id:
        raise repo.SolvingConflict("Step is outside this Goal")
    query = (
        select(
            project_runs.c.run_id, project_runs.c.context_json, project_runs.c.status
        )
        .where(
            project_runs.c.project_id == project.id,
            project_runs.c.work_ref == step_id,
            project_runs.c.task_kind.in_([EXECUTE, EXECUTE_CONCLUDE]),
        )
        .order_by(project_runs.c.created_at, project_runs.c.run_id)
    )
    runs = [
        (rid, status)
        for rid, context, status in conn.execute(query)
        if context.get("goal_id") == goal_id
    ]
    execution = step["execution_json"] or {}
    note = execution.get("checkpoint")
    final_fact = step.get("to_fact_id")
    final = bool(
        step["concluded_at"]
        and not execution.get("abandoned")
        and (execution.get("outcome") == "completed" or final_fact)
    )
    if final and not note and final_fact and final_fact not in {"origin", "goal"}:
        note = conn.scalar(
            select(repo.facts.c.claim).where(
                repo.facts.c.project_id == project.id, repo.facts.c.id == final_fact
            )
        )
    result = {
        "step_id": step_id,
        "status": "closed"
        if step["concluded_at"]
        else (
            "awaiting_replan"
            if execution.get("awaiting_replan")
            else (runs[-1][1] if runs else "queued")
        ),
        "outcome": execution.get("outcome"),
        "note_kind": ("conclusion" if final else "checkpoint") if note else "none",
    }
    if note:
        if len(json.dumps(note, ensure_ascii=False).encode()) <= 100_000:
            result["note"] = note
        else:
            result["details"] = {"tool": "get_node", "kind": "step", "id": step_id}
    return result, [rid for rid, _ in runs], (project.id, goal_id, step_id)


def read(client, key, namespace, located, args, *, exclude_kinds=None):
    result, run_ids, scope = located
    excluded = list(exclude_kinds or [])

    def sign(position):
        parts = (
            [namespace, *scope, position]
            if not excluded
            else [namespace, *scope, excluded, position]
        )
        value = json.dumps(parts, separators=(",", ":")).encode()
        return hmac.new(key.encode(), value, hashlib.sha256).hexdigest()

    position = {"limit": args.get("limit", 20)}
    if excluded:
        position["exclude_kinds"] = excluded
    if args.get("event_id") is not None:
        if args.get("cursor"):
            raise repo.SolvingConflict("read one event or a page")
        position.update(event_id=args["event_id"], offset=args.get("offset", 0))
    elif args.get("offset"):
        raise repo.SolvingConflict("offset requires event_id")
    if cursor := args.get("cursor"):
        try:
            direction, high, anchor, signature = cursor.split(".")
            payload = ".".join((direction, high, anchor))
            if direction not in {"older", "newer"} or not hmac.compare_digest(
                signature, sign(payload)
            ):
                raise ValueError
            position.update(direction=direction, snapshot=int(high), anchor=int(anchor))
        except ValueError:
            raise repo.SolvingConflict("cursor does not belong to this Step") from None
    if not run_ids:
        if "event_id" in position:
            raise repo.SolvingNotFound("Step has no recorded events")
        return {**result, "events": [], "older_cursor": None, "newer_cursor": None}
    window = client.event_window(run_ids, **position)
    if "event_id" in position:
        return {"step_id": result["step_id"], **window}
    for direction in ("older", "newer"):
        anchor = window.pop(direction)
        cursor = None
        if anchor:
            payload = f"{direction}.{window['snapshot']}.{anchor}"
            cursor = f"{payload}.{sign(payload)}"
        result[direction + "_cursor"] = cursor
    result["events"] = window["events"]
    return result
