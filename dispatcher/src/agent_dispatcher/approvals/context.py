"""Bounded, server-owned execution context for approval analysis, never an authorization."""

import json
import re

from sqlalchemy import func, select

from agent_dispatcher.persistence import agent_run_events, agent_runs
from agent_dispatcher.persistence.tables import approval_requests

MAX_EVENTS = 12
MAX_RUNS = 3
MAX_APPROVALS = 5
MAX_CONTEXT_CHARS = 12000
EVENT_KINDS = ("think", "tool_use", "tool_result", "error", "approval_decision")
CREDENTIAL = re.compile(
    r"""(?i)((?:authorization|proxy-authorization|cookie|set-cookie|password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret)["']?\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|(?:Bearer\s+|Basic\s+)?[^\s,;&}\]]+)"""
)


def scrub(text, redact):
    text = redact(text or "")
    text = re.sub(
        r"-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)",
        "[REDACTED PRIVATE KEY]",
        text,
        flags=re.S,
    )
    text = re.sub(r"(https?://)[^/\s:@]+:[^/\s@]+@", r"\1[REDACTED]@", text)
    text = re.sub(
        r"""(?im)((?:set-)?cookie["']?\s*[:=]\s*)[^\r\n]*""", r"\1[REDACTED]", text
    )
    text = CREDENTIAL.sub(r'\1"[REDACTED]"', text)
    return re.sub(
        r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED JWT]", text
    )


def authorization_excerpt(prompt):
    """Pull the bounded Origin/authorization block from the run prompt."""
    match = re.search(
        r"^### (?:Origin[^\n]*|授权[^\n]*)\s*\n+```\n?(.*?)\n?```",
        prompt,
        flags=re.M | re.S,
    )
    if match:
        return match.group(1).strip()[:2000]
    match = re.search(
        r"^### (?:Origin[^\n]*|授权[^\n]*)\s*\n(.*?)(?=^### |\Z)",
        prompt,
        flags=re.M | re.S,
    )
    block = match.group(1) if match else ""
    return re.sub(r"```[a-z]*\n?|```", "", block).strip()[:2000]


def recent_approvals(database, namespace, run, redact):
    """Latest decided approvals from this project's runs; never an authorization."""
    spec = json.loads(run["spec_json"])
    project = spec.get("correlation", {}).get("project_id")
    if not project:
        return []
    with database.connection() as conn:
        rows = (
            conn.execute(
                select(
                    approval_requests.c.command,
                    approval_requests.c.status,
                    approval_requests.c.decided_by,
                    approval_requests.c.created_at,
                )
                .join(agent_runs, agent_runs.c.id == approval_requests.c.run_id)
                .where(
                    agent_runs.c.namespace == namespace,
                    agent_runs.c.client_id == run["client_id"],
                    func.json_extract(
                        agent_runs.c.spec_json, "$.correlation.project_id"
                    )
                    == project,
                    approval_requests.c.status.in_(
                        ("approved", "consumed", "denied", "expired")
                    ),
                )
                .order_by(approval_requests.c.created_at.desc())
                .limit(MAX_APPROVALS)
            )
            .mappings()
            .all()
        )
    return [
        {
            "command": scrub(row["command"], redact)[:200],
            "status": row["status"],
            "decided_by": scrub(row["decided_by"] or "", redact)[:64],
            "created_at": row["created_at"].isoformat(),
        }
        for row in rows
    ]


def recent_context(database, namespace, run, attempt, redact):
    """Only the active attempt and explicit resume ancestors; never parallel parents.

    Pi's persisted `think` events currently combine assistant text and reasoning.
    Label them as agent notes rather than inventing conversation roles. No raw
    context is returned to the browser or persisted in an approval record.
    """
    spec = json.loads(run["spec_json"])
    project = spec.get("correlation", {}).get("project_id")
    prompt = scrub(spec.get("prompt", {}).get("text", ""), redact)
    authorization = authorization_excerpt(prompt)
    context = {
        "source": "dispatcher_execution_log",
        "task_excerpt": prompt[:1600],
        "authorization_excerpt": authorization,
        "recent_approvals": recent_approvals(database, namespace, run, redact),
        "events": [],
        "truncated": len(prompt) > 1600 or len(authorization) >= 2000,
        "limits": {"events": MAX_EVENTS, "resume_runs": MAX_RUNS, "approvals": MAX_APPROVALS},
    }
    newest = []
    seen = set()
    current = run
    before = None
    with database.connection() as conn:
        for _ in range(MAX_RUNS):
            if current["id"] in seen:
                context["truncated"] = True
                break
            seen.add(current["id"])
            conditions = [
                agent_run_events.c.run_id == current["id"],
                agent_run_events.c.attempt == attempt,
                agent_run_events.c.kind.in_(EVENT_KINDS),
            ]
            if before is not None:
                conditions.append(agent_run_events.c.recorded_at <= before)
            remaining = MAX_EVENTS - len(newest)
            rows = (
                conn.execute(
                    select(agent_run_events)
                    .where(*conditions)
                    .order_by(agent_run_events.c.id.desc())
                    .limit(remaining + 1)
                )
                .mappings()
                .all()
            )
            context["truncated"] |= len(rows) > remaining
            for row in rows[:remaining]:
                content = scrub(row["content"], redact)
                context["truncated"] |= len(content) > 700
                newest.append(
                    {
                        "run_id": current["id"],
                        "attempt": attempt,
                        "kind": "agent_note" if row["kind"] == "think" else row["kind"],
                        "tool": scrub(row["tool_name"], redact)[:128],
                        "call_id": scrub(row["call_id"], redact)[:128],
                        "content": content[:700],
                        "is_error": bool(row["is_error"]),
                    }
                )
            parent_id = spec.get("resume_session_from")
            if not parent_id:
                break
            if len(newest) >= MAX_EVENTS or not project:
                context["truncated"] = True
                break
            before = current["created_at"]
            parent = (
                conn.execute(
                    select(agent_runs).where(
                        agent_runs.c.id == parent_id,
                        agent_runs.c.namespace == namespace,
                        agent_runs.c.client_id == run["client_id"],
                    )
                )
                .mappings()
                .one_or_none()
            )
            if parent is None:
                context["truncated"] = True
                break
            parent_spec = json.loads(parent["spec_json"])
            if parent_spec.get("correlation", {}).get("project_id") != project:
                context["truncated"] = True
                break
            current, spec, attempt = parent, parent_spec, parent["attempt_count"]
        else:
            context["truncated"] = True
    context["events"] = list(reversed(newest))
    while len(json.dumps(context, ensure_ascii=False)) > MAX_CONTEXT_CHARS:
        context["events"].pop(0)
        context["truncated"] = True
    return context
