"""Human-in-the-loop (HITL) approvals, operator questions, and login takeover commands."""

from __future__ import annotations

from typing import Any

from cyber_agent.cli_app.client import ApiClient, quote_segment
from cyber_agent.cli_app.output import OutputRenderer


def _session_status(session: dict[str, Any]) -> str:
    parts: list[str] = []
    base = session.get("takeover_status") or session.get("status")
    if base:
        parts.append(str(base))
    if session.get("human"):
        parts.append("human")
    for flag, label in (
        ("prepare_pending", "preparing"),
        ("handback_pending", "handback_pending"),
        ("activation_pending", "activation_pending"),
        ("cleanup_pending", "cleanup_pending"),
        ("recovery_required", "recovery_required"),
    ):
        if session.get(flag):
            parts.append(label)
    return ",".join(parts) if parts else "-"


def cmd_hitl_approvals(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    if args.history:
        data = client.get(
            f"/api/projects/{pid}/approvals/history",
            params={"status": args.status or "all"},
        )
        items = data.get("items", data) if isinstance(data, dict) else (data or [])
    else:
        data = client.get(f"/api/projects/{pid}/approvals")
        items = data if isinstance(data, list) else []

    rows = []
    for a in items if isinstance(items, list) else []:
        if not isinstance(a, dict):
            continue
        tool = a.get("tool") or a.get("tool_name") or a.get("kind") or "-"
        command = a.get("command") or "-"
        summary = (
            a.get("rationale")
            or a.get("audit_reason")
            or a.get("note")
            or a.get("summary")
            or a.get("reason")
            or a.get("command")
            or "-"
        )
        rows.append(
            (
                a.get("id") or a.get("approval_id") or "",
                a.get("status", "pending"),
                tool,
                a.get("run_id") or "-",
                command,
                summary,
            )
        )
    renderer.emit(
        data,
        headers=["ID", "STATUS", "TOOL", "RUN_ID", "COMMAND", "SUMMARY"],
        rows=rows,
        empty_message="No approvals.",
    )
    return 0


def cmd_hitl_decide_approval(
    args, client: ApiClient, renderer: OutputRenderer, *, approved: bool
) -> int:
    pid = quote_segment(args.pid)
    aid = quote_segment(args.approval_id)
    data = client.post(
        f"/api/projects/{pid}/approvals/{aid}/decision",
        json_body={
            "approved": approved,
            "note": args.note or "",
            "decided_by": args.by,
        },
    )
    renderer.emit(
        data,
        kv=[
            ("Approval", args.approval_id),
            ("Decision", "approved" if approved else "denied"),
            ("Decided By", args.by),
            ("Note", args.note or "-"),
        ],
    )
    return 0


def cmd_hitl_questions(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(
        f"/api/projects/{pid}/operator-requests",
        params={"pending_only": not bool(args.all)},
    )
    items = data.get("requests", []) if isinstance(data, dict) else []
    renderer.emit(
        data,
        headers=["REQUEST_ID", "STATUS", "RUN_ID", "QUESTION"],
        rows=[
            (
                q.get("request_id") or q.get("id") or "",
                q.get("status", ""),
                q.get("run_id", ""),
                q.get("question") or q.get("prompt") or "",
            )
            for q in items
        ],
        empty_message="No operator questions.",
    )
    return 0


def cmd_hitl_answer(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    rid = quote_segment(args.request_id)
    data = client.post(
        f"/api/projects/{pid}/operator-requests/{rid}/answer",
        json_body={"answer": args.answer},
    )
    renderer.emit(data)
    return 0


def cmd_hitl_cancel_question(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    rid = quote_segment(args.request_id)
    body = {"reason": args.reason} if args.reason else None
    data = client.post(
        f"/api/projects/{pid}/operator-requests/{rid}/cancel",
        json_body=body,
    )
    renderer.emit(data)
    return 0


def cmd_hitl_login_status(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/login")
    if not isinstance(data, dict):
        renderer.emit(data)
        return 0
    sessions = data.get("sessions", [])
    kv = [
        ("Project", args.pid),
        ("Available", data.get("available")),
        ("Can Prepare", data.get("can_prepare")),
        ("Accounts", ",".join(data.get("accounts") or []) or "-"),
        ("Skipped Sites", len(data.get("skipped_sites") or [])),
        ("Active Sessions", len(sessions)),
    ]
    rows = []
    for s in sessions:
        if not isinstance(s, dict):
            continue
        sid = s.get("session_id") or s.get("id") or ""
        rows.append(
            (
                sid,
                s.get("account") or "-",
                _session_status(s),
                f"{client.base_url}/login-browser/{quote_segment(sid)}" if sid else "-",
            )
        )
    renderer.emit(
        data,
        kv=kv,
        headers=["SESSION_ID", "ACCOUNT", "STATUS", "TAKEOVER_URL"],
        rows=rows,
        empty_message="No active login sessions.",
    )
    return 0


def cmd_hitl_login_prepare(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.post(
        f"/api/projects/{pid}/login/prepare",
        json_body={"account": args.account},
    )
    session_id = None
    if isinstance(data, dict):
        session_id = data.get("session_id") or data.get("id")
    takeover_url = (
        f"{client.base_url}/login-browser/{quote_segment(session_id)}"
        if session_id
        else None
    )
    enriched: Any = (
        {**data, "takeover_url": takeover_url}
        if isinstance(data, dict) and takeover_url
        else data
    )
    kv = [
        ("Project", args.pid),
        ("Account", args.account),
        ("Session ID", session_id or "-"),
        ("Takeover URL", takeover_url or "-"),
    ]
    renderer.emit(enriched, kv=kv)
    return 0


def cmd_hitl_login_skip(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    body: dict[str, Any] = {
        "available": False,
        "session_id": args.session_id,
    }
    if args.request_id:
        body["request_id"] = args.request_id
    data = client.post(f"/api/projects/{pid}/login/availability", json_body=body)
    renderer.emit(data)
    return 0
