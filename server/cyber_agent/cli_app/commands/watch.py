"""Live project / run watching and incremental event tailing."""

from __future__ import annotations

import json
import math
import time
from typing import Any

import yaml

from cyber_agent.cli_app.client import ApiClient, quote_segment
from cyber_agent.cli_app.errors import CliError, UsageError
from cyber_agent.cli_app.output import OutputRenderer

TERMINAL_PROJECT_STATUSES = {
    "completed",
    "failed",
    "timed_out",
    "cancelled",
    "archived",
}
TERMINAL_RUN_STATUSES = {"succeeded", "failed", "cancelled", "yielded", "timed_out"}
_EVENT_PAGE_LIMIT = 200
_MAX_CONTENT_PREVIEW = 400


def _safe_get(
    client: ApiClient, path: str, *, params: dict[str, Any] | None = None
) -> Any:
    try:
        return client.get(path, params=params)
    except CliError:
        return None


def _collect_snapshot(
    client: ApiClient, pid: str, *, run_id: str | None = None
) -> dict[str, Any]:
    pid_q = quote_segment(pid)
    detail = client.get(f"/api/projects/{pid_q}")
    runs_resp = _safe_get(client, f"/api/projects/{pid_q}/runs") or {}
    runs = runs_resp.get("runs", []) if isinstance(runs_resp, dict) else []

    approvals = _safe_get(client, f"/api/projects/{pid_q}/approvals")
    pending_approvals = approvals if isinstance(approvals, list) else []

    op_req = _safe_get(
        client,
        f"/api/projects/{pid_q}/operator-requests",
        params={"pending_only": True},
    )
    pending_questions = (
        op_req.get("requests", []) if isinstance(op_req, dict) else []
    )

    login = _safe_get(client, f"/api/projects/{pid_q}/login")
    login_sessions = login.get("sessions", []) if isinstance(login, dict) else []

    project = detail.get("project", {}) if isinstance(detail, dict) else {}
    return {
        "project_id": pid,
        "status": project.get("status"),
        "phase": detail.get("phase") if isinstance(detail, dict) else None,
        "title": project.get("title"),
        "counts": {
            "goals": len(detail.get("goals", [])) if isinstance(detail, dict) else 0,
            "facts": len(detail.get("facts", [])) if isinstance(detail, dict) else 0,
            "steps": len(detail.get("intents", [])) if isinstance(detail, dict) else 0,
            "runs": len(runs),
        },
        "runs": runs,
        "pending_approvals": pending_approvals,
        "pending_questions": pending_questions,
        "login_sessions": login_sessions,
        "target_run": run_id,
    }


def _format_event_line(run_id: str, ev: dict[str, Any]) -> str:
    seq = ev.get("seq", "?")
    kind = ev.get("kind") or ev.get("event_type") or ev.get("type") or "event"
    ts = ev.get("recorded_at") or ev.get("ts") or ""
    tool_name = str(ev.get("tool_name") or "").strip()
    raw_text = (
        ev.get("content")
        or ev.get("summary")
        or ev.get("message")
        or ""
    )
    text = str(raw_text).replace("\r", " ").replace("\n", " ").strip()
    if len(text) > _MAX_CONTENT_PREVIEW:
        text = text[: _MAX_CONTENT_PREVIEW - 1] + "…"
    if tool_name and text:
        msg = f"{tool_name}: {text}"
    else:
        msg = text or tool_name
    suffix = f" {msg}" if msg else ""
    return f"[{run_id} #{seq}] {ts} {kind}{suffix}".strip()


def _emit_stream_record(renderer: OutputRenderer, payload: dict[str, Any]) -> None:
    if renderer.mode == "json":
        renderer.print_line(json.dumps(payload, ensure_ascii=False, default=str))
    elif renderer.mode == "yaml":
        doc = yaml.safe_dump(payload, allow_unicode=True, sort_keys=False)
        renderer.stdout.write("---\n" + doc)
        renderer.stdout.flush()


def _drain_run_events(
    client: ApiClient,
    renderer: OutputRenderer,
    pid: str,
    rid: str,
    last_seq: dict[str, int],
    last_cursor: dict[str, int],
) -> None:
    pid_q = quote_segment(pid)
    rid_q = quote_segment(rid)
    while True:
        prev_seq = last_seq.get(rid, -1)
        prev_cursor = last_cursor.get(rid, -1)
        query_since = max(0, prev_cursor if prev_cursor >= 0 else prev_seq)
        ev_resp = _safe_get(
            client,
            f"/api/projects/{pid_q}/runs/{rid_q}/events",
            params={"since": query_since, "limit": _EVENT_PAGE_LIMIT},
        )
        events = ev_resp.get("events", []) if isinstance(ev_resp, dict) else []
        if not events:
            break

        advanced = False
        for ev in events:
            if not isinstance(ev, dict):
                continue
            ev_id = ev.get("id")
            if isinstance(ev_id, int) and not isinstance(ev_id, bool):
                if ev_id > last_cursor.get(rid, -1):
                    last_cursor[rid] = ev_id
                    advanced = True
            seq = ev.get("seq")
            if isinstance(seq, int) and not isinstance(seq, bool):
                if seq <= last_seq.get(rid, -1):
                    continue
                last_seq[rid] = seq
                advanced = True

            if renderer.mode in {"json", "yaml"}:
                _emit_stream_record(
                    renderer,
                    {"type": "event", "run_id": rid, "event": ev},
                )
            else:
                renderer.print_line(_format_event_line(rid, ev))

        if len(events) < _EVENT_PAGE_LIMIT or not advanced:
            break


def cmd_watch(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = args.pid
    pid_q = quote_segment(pid)
    target_run = args.run
    raw_interval = float(args.interval)
    if not math.isfinite(raw_interval) or raw_interval <= 0:
        raise UsageError(
            f"--interval must be a finite positive number, got: {args.interval!r}"
        )
    interval = max(0.2, raw_interval)

    if not args.follow:
        snap = _collect_snapshot(client, pid, run_id=target_run)
        events: list[dict[str, Any]] = []
        if target_run:
            rid_q = quote_segment(target_run)
            ev_resp = _safe_get(
                client,
                f"/api/projects/{pid_q}/runs/{rid_q}/events",
                params={"since": 0, "limit": _EVENT_PAGE_LIMIT},
            )
            if isinstance(ev_resp, dict):
                events = ev_resp.get("events", [])
            snap["events"] = events

        kv = [
            ("Project", f"{pid} ({snap.get('title') or '-'})"),
            ("Status", snap.get("status")),
            ("Phase", snap.get("phase")),
            (
                "Graph",
                f"goals={snap['counts']['goals']} facts={snap['counts']['facts']} "
                f"steps={snap['counts']['steps']} runs={snap['counts']['runs']}",
            ),
            ("Pending Approvals", len(snap["pending_approvals"])),
            ("Pending Questions", len(snap["pending_questions"])),
            ("Login Sessions", len(snap["login_sessions"])),
        ]
        recent_runs = snap["runs"][-10:]
        renderer.emit(
            snap,
            kv=kv,
            headers=["RUN_ID", "KIND", "STATUS", "MODEL", "EVENTS"],
            rows=[
                (
                    r.get("run_id", ""),
                    r.get("task_kind", ""),
                    r.get("status", ""),
                    r.get("llm_model_id", ""),
                    r.get("event_count", 0),
                )
                for r in recent_runs
            ],
            empty_message="No runs yet.",
        )
        if renderer.mode == "human" and events:
            renderer.print_line("")
            for ev in events[-20:]:
                renderer.print_line(_format_event_line(target_run or "", ev))
        return 0

    last_seq: dict[str, int] = {}
    last_cursor: dict[str, int] = {}
    drained_terminal_runs: set[str] = set()
    last_state: tuple[Any, Any, int, int, int] | None = None

    try:
        while True:
            snap = _collect_snapshot(client, pid, run_id=target_run)
            state_key = (
                snap.get("status"),
                snap.get("phase"),
                len(snap["pending_approvals"]),
                len(snap["pending_questions"]),
                len(snap["login_sessions"]),
            )
            if state_key != last_state:
                last_state = state_key
                if renderer.mode in {"json", "yaml"}:
                    _emit_stream_record(renderer, {"type": "status", **snap})
                else:
                    renderer.print_line(
                        f"[project {pid}] status={snap['status']} phase={snap['phase']} "
                        f"runs={snap['counts']['runs']} approvals={len(snap['pending_approvals'])} "
                        f"questions={len(snap['pending_questions'])} logins={len(snap['login_sessions'])}"
                    )
                    for item in snap["pending_approvals"]:
                        aid = item.get("id") or item.get("approval_id")
                        renderer.print_line(f"  ! approval pending: {aid}")
                    for item in snap["pending_questions"]:
                        qid = item.get("request_id") or item.get("id")
                        renderer.print_line(
                            f"  ! question pending: {qid} — {item.get('question', '')}"
                        )
                    for item in snap["login_sessions"]:
                        sid = item.get("session_id") or item.get("id")
                        sid_q = quote_segment(sid) if sid else ""
                        renderer.print_line(
                            f"  ! login session: {sid} ({client.base_url}/login-browser/{sid_q})"
                        )

            run_status_by_id: dict[str, Any] = {
                r["run_id"]: r.get("status")
                for r in snap["runs"]
                if isinstance(r, dict) and r.get("run_id")
            }

            if target_run:
                watch_run_ids = [target_run]
            else:
                watch_run_ids = [
                    rid
                    for rid in run_status_by_id
                    if rid not in drained_terminal_runs
                ]

            for rid in watch_run_ids:
                _drain_run_events(client, renderer, pid, rid, last_seq, last_cursor)
                if run_status_by_id.get(rid) in TERMINAL_RUN_STATUSES:
                    drained_terminal_runs.add(rid)

            # Termination check
            if target_run:
                matched = next(
                    (
                        r
                        for r in snap["runs"]
                        if isinstance(r, dict) and r.get("run_id") == target_run
                    ),
                    None,
                )
                if matched and matched.get("status") in TERMINAL_RUN_STATUSES:
                    return 0
                if matched is None and snap.get("status") in TERMINAL_PROJECT_STATUSES:
                    raise CliError(
                        f"Run {target_run!r} not found in project {pid} "
                        f"(project status is {snap.get('status')})",
                        exit_code=1,
                    )
            elif snap.get("status") in TERMINAL_PROJECT_STATUSES:
                return 0

            time.sleep(interval)
    except KeyboardInterrupt:
        return 0
