"""Asset inventory, coverage, scope override, ledger, and intercept-rule commands."""

from __future__ import annotations

from typing import Any

from cyber_agent.cli_app.client import ApiClient, quote_segment
from cyber_agent.cli_app.output import OutputRenderer


def _flatten_intercept_rules(raw_rules: Any) -> list[tuple[str, str, str, str]]:
    """Flatten real nested dict rules ({block/allow: {kind: [values]}}) or list of dicts."""
    rows: list[tuple[str, str, str, str]] = []
    if isinstance(raw_rules, dict):
        action_order = [a for a in ("block", "allow") if a in raw_rules]
        action_order.extend(
            sorted(k for k in raw_rules if k not in {"block", "allow"})
        )
        for action in action_order:
            by_kind = raw_rules.get(action)
            if not isinstance(by_kind, dict):
                continue
            kind_order = [k for k in ("domain_suffix", "cidr") if k in by_kind]
            kind_order.extend(
                sorted(k for k in by_kind if k not in {"domain_suffix", "cidr"})
            )
            for kind in kind_order:
                values = by_kind.get(kind)
                if not isinstance(values, list):
                    continue
                for entry in values:
                    if isinstance(entry, dict):
                        rows.append(
                            (
                                str(entry.get("kind") or kind),
                                str(entry.get("value", "")),
                                str(entry.get("action") or action),
                                str(entry.get("note") or "-"),
                            )
                        )
                    else:
                        rows.append((str(kind), str(entry), str(action), "-"))
        return rows

    if isinstance(raw_rules, list):
        for entry in raw_rules:
            if isinstance(entry, dict):
                rows.append(
                    (
                        str(entry.get("kind", "")),
                        str(entry.get("value", "")),
                        str(entry.get("action", "")),
                        str(entry.get("note") or "-"),
                    )
                )
    return rows


def cmd_asset_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(
        f"/api/projects/{pid}/assets",
        params={
            "scope_status": args.scope,
            "kind": args.kind,
            "query": args.q,
            "limit": args.limit,
        },
    )
    items = data.get("items", []) if isinstance(data, dict) else []
    renderer.emit(
        data,
        headers=["ID", "KIND", "SCOPE", "ROLE", "LABEL"],
        rows=[
            (
                a.get("id") or a.get("asset_id") or "",
                a.get("kind", ""),
                a.get("scope_status", ""),
                a.get("role", ""),
                a.get("label", ""),
            )
            for a in items
        ],
        empty_message="No assets found.",
    )
    return 0


def cmd_asset_coverage(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    if args.gaps:
        data = client.get(
            f"/api/projects/{pid}/coverage-ledger/assets",
            params={"risk": "gaps"},
        )
        items = data.get("items", []) if isinstance(data, dict) else []
        renderer.emit(
            data,
            headers=["ID", "KIND", "SCOPE", "LABEL"],
            rows=[
                (
                    a.get("id") or a.get("asset_id") or "",
                    a.get("kind", ""),
                    a.get("scope_status", ""),
                    a.get("label", ""),
                )
                for a in items
            ],
            empty_message="No coverage gaps found.",
        )
        return 0

    data = client.get(f"/api/projects/{pid}/assets/coverage")
    renderer.emit(data)
    return 0


def cmd_asset_scope_set(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    aid = quote_segment(args.asset_id)
    data = client.put(
        f"/api/projects/{pid}/assets/{aid}/scope",
        json_body={"status": args.status, "reason": args.reason},
    )
    renderer.emit(
        data,
        kv=[
            ("Project", args.pid),
            ("Asset", args.asset_id),
            ("Scope", data.get("scope_status", args.status) if isinstance(data, dict) else args.status),
            ("Reason", args.reason),
        ],
    )
    return 0


def cmd_asset_ledger(args, client: ApiClient, renderer: OutputRenderer) -> int:
    if args.realm or args.project_id:
        data = client.get(
            "/api/dast/ledger",
            params={"realm": args.realm, "project_id": args.project_id},
        )
    else:
        data = client.get("/api/asset-ledger")
    renderer.emit(data)
    return 0


def cmd_asset_intercept_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.get("/api/dast/intercept-rules")
    raw_rules = data.get("rules") if isinstance(data, dict) else None
    rows = _flatten_intercept_rules(raw_rules)
    renderer.emit(
        data,
        headers=["KIND", "VALUE", "ACTION", "NOTE"],
        rows=rows,
        empty_message="No intercept rules configured.",
    )
    return 0


def cmd_asset_intercept_set(args, client: ApiClient, renderer: OutputRenderer) -> int:
    body = {
        "kind": args.kind,
        "value": args.value,
        "action": args.action,
        "note": args.note,
    }
    data = client.put("/api/dast/intercept-rules", json_body=body)
    renderer.emit(data)
    return 0
