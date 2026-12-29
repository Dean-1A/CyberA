"""Read-only recorded HTTP traffic search and exchange inspection."""

from __future__ import annotations

from cyber_agent.cli_app.client import ApiClient, quote_segment
from cyber_agent.cli_app.output import OutputRenderer


def cmd_traffic_search(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(
        f"/api/projects/{pid}/traffic",
        params={
            "host": args.host,
            "method": args.method,
            "path_contains": args.path,
            "status_min": args.status_min,
            "status_max": args.status_max,
            "identity": args.identity,
            "limit": args.limit,
            "offset": args.offset,
        },
    )
    if not isinstance(data, dict):
        renderer.emit(data)
        return 0
    if not data.get("available", False):
        renderer.emit(
            data,
            kv=[
                ("Project", args.pid),
                ("Available", "false"),
                ("Detail", "No recorded traffic store available for this project."),
            ],
        )
        return 0

    items = data.get("items", [])
    renderer.emit(
        data,
        headers=["ID", "STATUS", "METHOD", "HOST", "RESP_LEN", "URL"],
        rows=[
            (
                item.get("id", ""),
                item.get("status", ""),
                item.get("method", ""),
                item.get("host", ""),
                item.get("resp_len", ""),
                item.get("url", ""),
            )
            for item in items
        ],
        empty_message="No matching traffic exchanges.",
    )
    return 0


def cmd_traffic_get(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    tid = quote_segment(args.traffic_id)
    data = client.get(f"/api/projects/{pid}/traffic/{tid}")
    if renderer.mode in {"json", "yaml"} or not isinstance(data, dict):
        renderer.emit(data)
        return 0

    kv = [
        ("ID", data.get("id", args.traffic_id)),
        ("Method", data.get("method")),
        ("Status", data.get("status")),
        ("URL", data.get("url")),
        ("Host", data.get("host")),
        ("Content-Type", data.get("content_type")),
        ("Req Bytes", data.get("req_len")),
        ("Resp Bytes", data.get("resp_len")),
    ]
    renderer.emit(data, kv=kv)
    if data.get("request"):
        renderer.print_line("\n--- REQUEST ---")
        renderer.print_line(str(data["request"]))
    if data.get("response"):
        renderer.print_line("\n--- RESPONSE ---")
        renderer.print_line(str(data["response"]))
    return 0
