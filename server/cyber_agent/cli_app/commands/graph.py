"""Fact-Goal-Step (FGS) inspection, primitives, hypotheses, signals, and telemetry."""

from __future__ import annotations

from cyber_agent.cli_app.client import ApiClient, quote_segment
from cyber_agent.cli_app.output import OutputRenderer


def cmd_graph_show(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    detail = client.get(f"/api/projects/{pid}")
    heat = client.get(f"/api/projects/{pid}/heat") if args.heat else None
    payload = {**detail, "heat": heat} if args.heat and isinstance(detail, dict) else detail

    project = detail.get("project", {}) if isinstance(detail, dict) else {}
    goals = detail.get("goals", []) if isinstance(detail, dict) else []
    facts = detail.get("facts", []) if isinstance(detail, dict) else []
    intents = detail.get("intents", []) if isinstance(detail, dict) else []
    hints = detail.get("hints", []) if isinstance(detail, dict) else []

    kv = [
        ("Project", f"{args.pid} ({project.get('title') or '-'})"),
        ("Phase", detail.get("phase") if isinstance(detail, dict) else "-"),
        ("Goals", len(goals)),
        ("Facts", len(facts)),
        ("Steps", len(intents)),
        ("Hints", len(hints)),
    ]
    if isinstance(heat, dict):
        kv.append(("Hot Facts", len(heat.get("hot_facts", []))))
        kv.append(("Cold Cards", len(heat.get("cold_cards", []))))

    renderer.emit(
        payload,
        kv=kv,
        headers=["FACT_ID", "CLAIM", "CREATED_AT"],
        rows=[
            (f.get("id", ""), f.get("claim", ""), f.get("created_at", ""))
            for f in facts[-20:]
        ],
        empty_message="No facts recorded yet.",
    )
    return 0


def cmd_graph_export(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    text = client.get(
        f"/api/projects/{pid}/export",
        params={"format": args.format},
        expect="text",
    )
    renderer.write_text_output(
        text or "",
        args.output,
        structured_payload={
            "project_id": args.pid,
            "format": args.format,
            "content": text or "",
        },
    )
    return 0


def cmd_graph_hint_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/hints")
    items = data if isinstance(data, list) else []
    renderer.emit(
        items,
        headers=["ID", "CREATOR", "CONTENT", "CREATED_AT"],
        rows=[
            (h.get("id", ""), h.get("creator", ""), h.get("content", ""), h.get("created_at", ""))
            for h in items
        ],
        empty_message="No hints.",
    )
    return 0


def cmd_graph_hint_add(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.post(
        f"/api/projects/{pid}/hints",
        json_body={"content": args.content, "creator": args.creator},
    )
    renderer.emit(
        data,
        kv=[
            ("ID", data.get("id") if isinstance(data, dict) else "-"),
            ("Creator", args.creator),
            ("Content", args.content),
        ],
    )
    return 0


def cmd_graph_goal_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/goals")
    items = data if isinstance(data, list) else []
    renderer.emit(
        items,
        headers=["ID", "STATUS", "PROPOSED_BY", "DESCRIPTION"],
        rows=[
            (
                g.get("id", ""),
                g.get("status", ""),
                g.get("proposed_by", ""),
                g.get("description", ""),
            )
            for g in items
        ],
        empty_message="No goals.",
    )
    return 0


def cmd_graph_goal_create(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    body = {
        "description": args.description,
        "seed_facts": args.seed_fact or [],
        "proposed_by": "user",
    }
    data = client.post(f"/api/projects/{pid}/goals", json_body=body)
    renderer.emit(data)
    return 0


def cmd_graph_step_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/intents")
    items = data if isinstance(data, list) else []
    renderer.emit(
        items,
        headers=["ID", "STATUS", "WORKER", "FROM", "TO", "DESCRIPTION"],
        rows=[
            (
                s.get("id", ""),
                "concluded" if s.get("concluded_at") else "open",
                s.get("worker") or "-",
                ",".join(s.get("from_facts") or []),
                s.get("to") or "-",
                s.get("description", ""),
            )
            for s in items
        ],
        empty_message="No steps.",
    )
    return 0


def cmd_graph_step_input(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    rid = quote_segment(args.run_id)
    data = client.get(f"/api/projects/{pid}/runs/{rid}/input")
    renderer.emit(data)
    return 0


def cmd_graph_primitive_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    resp = client.get(
        f"/api/projects/{pid}/primitives",
        params={"kind": args.kind},
    )
    items = resp.get("items", []) if isinstance(resp, dict) else []
    renderer.emit(
        resp,
        headers=["ID", "KIND", "SUBTYPE", "STATUS", "ASSET", "SUMMARY"],
        rows=[
            (
                p.get("id", ""),
                p.get("kind", ""),
                p.get("subtype", ""),
                p.get("status", ""),
                p.get("asset_id") or "-",
                p.get("summary", ""),
            )
            for p in items
        ],
        empty_message="No primitives.",
    )
    return 0


def cmd_graph_hypothesis_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    resp = client.get(
        f"/api/projects/{pid}/hypotheses",
        params={"goal_id": args.goal},
    )
    items = resp.get("items", []) if isinstance(resp, dict) else []
    renderer.emit(
        resp,
        headers=["ID", "GOAL", "STATUS", "CONF", "TITLE"],
        rows=[
            (
                h.get("id", ""),
                h.get("goal_id", ""),
                h.get("status", ""),
                h.get("confidence", ""),
                h.get("title", ""),
            )
            for h in items
        ],
        empty_message="No hypotheses.",
    )
    return 0


def cmd_graph_signal_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    resp = client.get(
        f"/api/projects/{pid}/passive-signals",
        params={"asset_id": args.asset},
    )
    items = resp.get("items", []) if isinstance(resp, dict) else []
    renderer.emit(
        resp,
        headers=["ID", "SEVERITY", "KIND", "ASSET", "TRAFFIC", "SUMMARY"],
        rows=[
            (
                s.get("id", ""),
                s.get("severity", ""),
                s.get("signal_kind", ""),
                s.get("asset_id") or "-",
                s.get("traffic_id") or "-",
                s.get("summary", ""),
            )
            for s in items
        ],
        empty_message="No passive signals.",
    )
    return 0


def cmd_graph_harness_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    resp = client.get(f"/api/projects/{pid}/harnesses")
    items = resp.get("items", []) if isinstance(resp, dict) else []
    renderer.emit(
        resp,
        headers=["ID", "NAME", "KIND", "VER", "SELF_TEST", "PATH"],
        rows=[
            (
                h.get("id", ""),
                h.get("name", ""),
                h.get("harness_kind", ""),
                h.get("version", ""),
                h.get("self_test_status", ""),
                h.get("script_path", ""),
            )
            for h in items
        ],
        empty_message="No harnesses.",
    )
    return 0


def cmd_graph_oob_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/oob-probes")
    items = data.get("probes", data.get("items", [])) if isinstance(data, dict) else []
    renderer.emit(
        data,
        headers=["ID", "PROTOCOL", "TOKEN", "CALLBACKS", "LAST_CALLBACK"],
        rows=[
            (
                p.get("probe_id") or p.get("id") or "",
                p.get("protocol", ""),
                p.get("token", ""),
                p.get("callback_count", 0),
                p.get("last_callback_at") or "-",
            )
            for p in items
            if isinstance(p, dict)
        ],
        empty_message="No OOB probes.",
    )
    return 0


def cmd_graph_review_queue_list(
    args, client: ApiClient, renderer: OutputRenderer
) -> int:
    pid = quote_segment(args.pid)
    resp = client.get(
        f"/api/projects/{pid}/review-queue",
        params={"status": args.status},
    )
    items = resp.get("items", []) if isinstance(resp, dict) else []
    renderer.emit(
        resp,
        headers=["ID", "STATUS", "TARGET", "TRIGGER", "REASON"],
        rows=[
            (
                i.get("id", ""),
                i.get("status", ""),
                f"{i.get('target_kind', '')}:{i.get('target_id', '')}",
                i.get("trigger_kind", ""),
                i.get("reason", ""),
            )
            for i in items
        ],
        empty_message="Review queue is empty.",
    )
    return 0


def cmd_graph_review_queue_resolve(
    args, client: ApiClient, renderer: OutputRenderer
) -> int:
    pid = quote_segment(args.pid)
    item_id = quote_segment(args.item_id)
    data = client.post(
        f"/api/projects/{pid}/review-queue/{item_id}/resolve",
        json_body={
            "status": args.status,
            "reviewer": args.reviewer,
        },
    )
    renderer.emit(data)
    return 0


def cmd_graph_telemetry(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/telemetry")
    budget = data.get("budget", {}) if isinstance(data, dict) else {}
    branches = data.get("branch_efficiency", {}) if isinstance(data, dict) else {}
    kv = [
        ("Project", data.get("project_id", args.pid) if isinstance(data, dict) else args.pid),
        ("Runs", data.get("run_count", 0) if isinstance(data, dict) else 0),
        ("Budget State", budget.get("state")),
        ("Total Tokens", budget.get("total_tokens")),
        ("Token Limit", budget.get("token_budget_limit")),
        ("Elapsed (s)", budget.get("elapsed_seconds")),
        ("High-Block Prefixes", len(data.get("high_block_prefixes", [])) if isinstance(data, dict) else 0),
        ("Deprioritized Branches", ",".join(data.get("deprioritized_branches", [])) or "-" if isinstance(data, dict) else "-"),
    ]
    rows = [
        (
            b.get("branch_id", k),
            b.get("run_count", 0),
            b.get("turns", 0),
            b.get("total_tokens", 0),
            b.get("useful_outputs") if b.get("useful_outputs") is not None else "-",
            "LOW" if b.get("low_yield") else "ok",
        )
        for k, b in branches.items()
        if isinstance(b, dict)
    ]
    renderer.emit(
        data,
        kv=kv,
        headers=["BRANCH", "RUNS", "TURNS", "TOKENS", "OUTPUTS", "YIELD"],
        rows=rows,
        empty_message="No branch telemetry recorded yet.",
    )
    return 0
