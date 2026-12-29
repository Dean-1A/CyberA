"""Final report profile, generation, status, cancellation, and export commands."""

from __future__ import annotations

import math
import time
from typing import Any

from cyber_agent.cli_app.client import ApiClient, quote_segment
from cyber_agent.cli_app.errors import CliError, UsageError
from cyber_agent.cli_app.output import OutputRenderer

TERMINAL_REPORT_STATUSES = {"succeeded", "failed", "cancelled", "yielded", "timed_out"}


def cmd_report_profiles(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/report/profiles")
    profiles = data.get("profiles", []) if isinstance(data, dict) else []
    renderer.emit(
        data,
        headers=["ID", "NAME", "VERSION", "FORMAT"],
        rows=[
            (p.get("id", ""), p.get("name", ""), p.get("version", ""), p.get("format", ""))
            for p in profiles
        ],
        empty_message="No report profiles available.",
    )
    return 0


def cmd_report_generate(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    raw_interval = float(args.interval)
    if args.wait and (not math.isfinite(raw_interval) or raw_interval <= 0):
        raise UsageError(
            f"--interval must be a finite positive number, got: {args.interval!r}"
        )
    body: dict[str, Any] = {
        "model_id": args.model,
        "allow_reproduction": not bool(args.no_repro),
    }
    if args.profile:
        body["profile_id"] = args.profile

    run = client.post(f"/api/projects/{pid}/report/runs", json_body=body)
    if args.wait:
        interval = max(0.2, raw_interval)
        while isinstance(run, dict) and run.get("status") not in TERMINAL_REPORT_STATUSES:
            time.sleep(interval)
            latest = client.get(f"/api/projects/{pid}/report/runs/latest")
            if isinstance(latest, dict):
                run = latest

    kv = [
        ("Project", args.pid),
        ("Generation ID", run.get("id") if isinstance(run, dict) else "-"),
        ("Run ID", run.get("run_id") if isinstance(run, dict) else "-"),
        ("Status", run.get("status") if isinstance(run, dict) else "-"),
        ("Model", run.get("model_id", args.model) if isinstance(run, dict) else args.model),
        ("Profile", run.get("profile_id") if isinstance(run, dict) else args.profile),
        ("Elapsed (s)", run.get("elapsed") if isinstance(run, dict) else "-"),
    ]
    if isinstance(run, dict) and run.get("error_message"):
        kv.append(("Error", run["error_message"]))
    renderer.emit(run, kv=kv)
    if args.wait and isinstance(run, dict) and run.get("status") != "succeeded":
        return 1
    return 0


def cmd_report_status(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(f"/api/projects/{pid}/report/runs/latest")
    if data is None:
        payload = {"project_id": args.pid, "status": "none"}
        renderer.emit(payload, kv=[("Project", args.pid), ("Status", "no report run yet")])
        return 0
    kv = [
        ("Project", args.pid),
        ("Generation ID", data.get("id") if isinstance(data, dict) else "-"),
        ("Run ID", data.get("run_id") if isinstance(data, dict) else "-"),
        ("Status", data.get("status") if isinstance(data, dict) else "-"),
        ("Model", data.get("model_id") if isinstance(data, dict) else "-"),
        ("Profile", data.get("profile_id") if isinstance(data, dict) else "-"),
        ("Elapsed (s)", data.get("elapsed") if isinstance(data, dict) else "-"),
    ]
    if isinstance(data, dict) and data.get("error_message"):
        kv.append(("Error", data["error_message"]))
    renderer.emit(data, kv=kv)
    return 0


def cmd_report_cancel(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    gid = quote_segment(args.generation_id)
    data = client.post(
        f"/api/projects/{pid}/report/runs/{gid}/cancel"
    )
    renderer.emit(data)
    return 0


def cmd_report_export(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    fmt = args.format
    if fmt == "md":
        saved = client.get(f"/api/projects/{pid}/report/final/saved")
        if saved is None:
            raise CliError(f"No saved report found for project {args.pid}", exit_code=1)
        markdown = saved.get("markdown", "") if isinstance(saved, dict) else str(saved)
        renderer.write_text_output(
            markdown,
            args.output,
            structured_payload={
                "project_id": args.pid,
                "format": "md",
                "revision": saved.get("revision") if isinstance(saved, dict) else None,
                "markdown": markdown,
            },
        )
        return 0

    if fmt == "zip":
        if not args.output:
            raise UsageError("Exporting a zip bundle requires -o/--output FILE")
        if args.revision and args.mode:
            rev = quote_segment(args.revision)
            content = client.get(
                f"/api/projects/{pid}/report/revisions/{rev}/bundle",
                params={"delivery_mode": args.mode},
                expect="bytes",
            )
        elif args.mode and not args.revision:
            raise UsageError("--mode requires --revision <32-hex-revision>")
        else:
            content = client.get(
                f"/api/projects/{pid}/report/final/bundle",
                params={"revision": args.revision},
                expect="bytes",
            )
        renderer.write_binary_output(
            content,
            args.output,
            extra={
                "project_id": args.pid,
                "format": "zip",
                "revision": args.revision,
                "mode": args.mode,
            },
        )
        return 0

    raise UsageError(f"Unsupported report export format: {fmt}")
