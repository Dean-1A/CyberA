"""Project lifecycle, settings, capability flags, and policy commands."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from cyber_agent.cli_app.client import (
    ApiClient,
    load_structured_file,
    parse_bool,
    quote_segment,
)
from cyber_agent.cli_app.errors import UsageError
from cyber_agent.cli_app.output import OutputRenderer


def cmd_project_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.get(
        "/api/projects",
        params={
            "status": args.status,
            "q": args.q,
            "limit": args.limit,
            "offset": args.offset,
        },
    )
    items = data if isinstance(data, list) else []
    rows = []
    for item in items:
        if not isinstance(item, dict):
            continue
        summary = item.get("completion_summary")
        findings_count = None
        if isinstance(summary, dict) and summary.get("reported_count") is not None:
            findings_count = summary.get("reported_count")
        elif item.get("finding_count") is not None:
            findings_count = item.get("finding_count")
        elif isinstance(summary, dict) and summary.get("findings_total") is not None:
            findings_count = summary.get("findings_total")
        elif item.get("findings_count") is not None:
            findings_count = item.get("findings_count")
        rows.append(
            (
                item.get("id", ""),
                item.get("status", ""),
                item.get("project_type", ""),
                item.get("title", ""),
                findings_count if findings_count is not None else "-",
                item.get("created_at", ""),
            )
        )
    renderer.emit(
        items,
        headers=["ID", "STATUS", "TYPE", "TITLE", "FINDINGS", "CREATED_AT"],
        rows=rows,
        empty_message="No projects found.",
    )
    return 0


def cmd_project_create(args, client: ApiClient, renderer: OutputRenderer) -> int:
    payload: dict[str, Any] = {
        "project_type": "dast",
        "title": args.title,
        "entry_url": args.target_url,
        "account_mode": args.account,
        "egress_pacing": args.pacing,
        "operator_attended": bool(args.attended),
        "decide_quiet_mode": bool(args.quiet_mode),
    }
    if args.scope_note:
        payload["scope_note"] = args.scope_note
    if args.hint:
        payload["hint"] = args.hint
    if args.runtime_profile:
        payload["runtime_profile"] = args.runtime_profile

    policy_doc: dict[str, Any] | None = None
    if args.policy:
        loaded_policy = load_structured_file(args.policy)
        if not isinstance(loaded_policy, dict):
            raise UsageError("Policy file must contain a JSON/YAML object")
        policy_doc = loaded_policy

    if args.material:
        mat_path = Path(args.material)
        if not mat_path.is_file():
            raise UsageError(f"Material ZIP file not found: {mat_path}")
        if mat_path.suffix.lower() != ".zip":
            raise UsageError(f"Material file must be a .zip archive: {mat_path}")
        with mat_path.open("rb") as fh:
            created = client.post(
                "/api/projects/dast",
                data={"request": json.dumps(payload, ensure_ascii=False)},
                files={"material": (mat_path.name, fh, "application/zip")},
            )
    else:
        created = client.post("/api/projects", json_body=payload)

    project_obj = (
        created.get("project")
        if isinstance(created, dict) and isinstance(created.get("project"), dict)
        else created
    )
    project_id = project_obj.get("id") if isinstance(project_obj, dict) else None

    applied_policy = None
    if policy_doc is not None:
        if not project_id:
            raise UsageError("Server did not return project id; cannot apply policy")
        applied_policy = client.put(
            f"/api/projects/{quote_segment(project_id)}/policy", json_body=policy_doc
        )

    result = (
        {**created, "applied_policy": applied_policy}
        if isinstance(created, dict) and applied_policy is not None
        else created
    )
    kv = [
        ("ID", project_id or "-"),
        ("Title", project_obj.get("title") if isinstance(project_obj, dict) else args.title),
        ("Status", project_obj.get("status") if isinstance(project_obj, dict) else "-"),
        ("Entry URL", args.target_url),
        ("Account Mode", args.account),
        ("Pacing", args.pacing),
    ]
    if applied_policy is not None:
        kv.append(
            (
                "Policy Version",
                applied_policy.get("version")
                if isinstance(applied_policy, dict)
                else "applied",
            )
        )
    renderer.emit(result, kv=kv)
    return 0


def cmd_project_get(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}")
    project = data.get("project", {}) if isinstance(data, dict) else {}
    summary = data.get("completion_summary") if isinstance(data, dict) else None
    kv = [
        ("ID", project.get("id", args.pid)),
        ("Title", project.get("title")),
        ("Type", project.get("project_type")),
        ("Status", project.get("status")),
        ("Phase", data.get("phase") if isinstance(data, dict) else None),
        ("Goals", len(data.get("goals", [])) if isinstance(data, dict) else 0),
        ("Facts", len(data.get("facts", [])) if isinstance(data, dict) else 0),
        ("Steps", len(data.get("intents", [])) if isinstance(data, dict) else 0),
        ("Hints", len(data.get("hints", [])) if isinstance(data, dict) else 0),
        ("Created", project.get("created_at")),
    ]
    if isinstance(summary, dict) and summary.get("goal_outcome"):
        kv.append(("Outcome", summary.get("goal_outcome")))
    renderer.emit(data, kv=kv)
    return 0


def cmd_project_rename(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.put(f"/api/projects/{pid}/title", json_body={"title": args.title})
    renderer.emit(
        data,
        kv=[
            ("ID", args.pid),
            ("Title", data.get("title", args.title) if isinstance(data, dict) else args.title),
        ],
    )
    return 0


def cmd_project_status(
    args, client: ApiClient, renderer: OutputRenderer, *, target_status: str
) -> int:
    pid = quote_segment(args.pid)
    data = client.put(
        f"/api/projects/{pid}/status", json_body={"status": target_status}
    )
    renderer.emit(
        data,
        kv=[
            ("ID", args.pid),
            (
                "Status",
                data.get("status", target_status) if isinstance(data, dict) else target_status,
            ),
        ],
    )
    return 0


def cmd_project_recover(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.post(f"/api/projects/{pid}/recover-model-failure")
    renderer.emit(data)
    return 0


def cmd_project_finalize(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.post(f"/api/projects/{pid}/finalize")
    renderer.emit(data)
    return 0


def cmd_project_reopen(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    body = {
        "creator": args.creator,
        "fact": {
            "claim": args.claim,
            "evidence": args.evidence,
        },
    }
    data = client.post(f"/api/projects/{pid}/reopen", json_body=body)
    renderer.emit(data)
    return 0


def cmd_project_delete(args, client: ApiClient, renderer: OutputRenderer) -> int:
    if not args.yes:
        if sys.stdin.isatty():
            renderer.stderr.write(f"Delete project {args.pid}? [y/N]: ")
            renderer.stderr.flush()
            answer = sys.stdin.readline().strip().lower()
            if answer not in {"y", "yes"}:
                raise UsageError("Deletion cancelled.")
        else:
            raise UsageError("Pass --yes to confirm project deletion.")
    pid = quote_segment(args.pid)
    client.delete(f"/api/projects/{pid}")
    payload = {"deleted": True, "project_id": args.pid}
    renderer.emit(payload, kv=[("Project", args.pid), ("Deleted", "true")])
    return 0


def cmd_project_settings_get(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/settings")
    renderer.emit(data)
    return 0


def cmd_project_settings_set(args, client: ApiClient, renderer: OutputRenderer) -> int:
    body: dict[str, Any] = {}
    if args.attended is not None:
        body["operator_attended"] = parse_bool(args.attended, "--attended")
    if args.quiet_mode is not None:
        body["decide_quiet_mode"] = parse_bool(args.quiet_mode, "--quiet-mode")
    if args.pacing is not None:
        body["egress_pacing"] = args.pacing
    if not body:
        raise UsageError(
            "Provide at least one setting: --attended, --quiet-mode, or --pacing"
        )
    pid = quote_segment(args.pid)
    data = client.put(f"/api/projects/{pid}/settings", json_body=body)
    renderer.emit(data)
    return 0


def cmd_project_capabilities_get(
    args, client: ApiClient, renderer: OutputRenderer
) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/capabilities")
    items = sorted(data.items()) if isinstance(data, dict) else []
    renderer.emit(data, headers=["FLAG", "VALUE"], rows=items)
    return 0


def _parse_capability_pairs(pairs: list[str]) -> dict[str, bool | str]:
    parsed: dict[str, bool | str] = {}
    for pair in pairs:
        if "=" not in pair:
            raise UsageError(f"Expected KEY=VALUE capability flag, got: {pair!r}")
        key, raw_val = pair.split("=", 1)
        key = key.strip()
        raw_val = raw_val.strip()
        if not key or not raw_val:
            raise UsageError(f"Expected non-empty KEY=VALUE, got: {pair!r}")
        lowered = raw_val.lower()
        if lowered in {"true", "false"}:
            parsed[key] = lowered == "true"
        else:
            parsed[key] = raw_val
    return parsed


def cmd_project_capabilities_set(
    args, client: ApiClient, renderer: OutputRenderer
) -> int:
    changes = _parse_capability_pairs(args.flags)
    pid = quote_segment(args.pid)
    data = client.put(f"/api/projects/{pid}/capabilities", json_body=changes)
    items = sorted(data.items()) if isinstance(data, dict) else []
    renderer.emit(data, headers=["FLAG", "VALUE"], rows=items)
    return 0


def cmd_project_policy_get(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/policy")
    current = data.get("current") if isinstance(data, dict) else None
    history = data.get("history", []) if isinstance(data, dict) else []
    kv = [
        ("Project", args.pid),
        ("Version", current.get("version") if isinstance(current, dict) else "(none)"),
        ("History Versions", len(history)),
    ]
    if isinstance(current, dict) and isinstance(current.get("policy"), dict):
        pol = current["policy"]
        kv.append(("Token Budget", pol.get("token_budget_limit")))
        kv.append(("Wall Clock (s)", pol.get("wall_clock_limit_seconds")))
    renderer.emit(data, kv=kv)
    return 0


def cmd_project_policy_apply(args, client: ApiClient, renderer: OutputRenderer) -> int:
    body = load_structured_file(args.file)
    if not isinstance(body, dict):
        raise UsageError("Policy file must contain a JSON/YAML object")
    pid = quote_segment(args.pid)
    data = client.put(f"/api/projects/{pid}/policy", json_body=body)
    renderer.emit(data)
    return 0
