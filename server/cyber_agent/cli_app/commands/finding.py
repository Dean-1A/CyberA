"""Finding inspection, review, retest, and markdown export commands."""

from __future__ import annotations

from typing import Any

from cyber_agent.cli_app.client import ApiClient, quote_segment
from cyber_agent.cli_app.output import OutputRenderer


def cmd_finding_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    data = client.get(
        f"/api/projects/{pid}/findings",
        params={"severity": args.severity, "query": args.q},
    )
    items = data if isinstance(data, list) else []
    renderer.emit(
        items,
        headers=["ID", "SEVERITY", "THREAT_CLASS", "VERIFICATION", "TITLE"],
        rows=[
            (
                f.get("id", ""),
                f.get("severity", ""),
                f.get("threat_class", ""),
                f.get("verification_status", ""),
                f.get("title", ""),
            )
            for f in items
        ],
        empty_message="No findings.",
    )
    return 0


def cmd_finding_show(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    fid = quote_segment(args.fid)
    data = client.get(f"/api/projects/{pid}/findings/{fid}")
    finding = data.get("finding", data) if isinstance(data, dict) else {}
    kv = [
        ("ID", finding.get("id", args.fid)),
        ("Title", finding.get("title")),
        ("Severity", finding.get("severity")),
        ("Threat Class", finding.get("threat_class")),
        ("PoE Level", finding.get("poe_level")),
        ("Verification", finding.get("verification_status")),
        ("Risk Summary", finding.get("risk_summary")),
    ]
    renderer.emit(data, kv=kv)
    return 0


def cmd_finding_review(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    viewed_res = None
    if args.mark_viewed:
        viewed_res = client.post(
            f"/api/projects/{pid}/outcomes/evidence-viewed",
            json_body={"finding_id": args.fid, "viewer": args.reviewer},
        )
    review_res = client.post(
        f"/api/projects/{pid}/outcomes/human-review",
        json_body={
            "finding_id": args.fid,
            "reviewer": args.reviewer,
            "status": args.status,
            "note": args.note or "",
            "require_evidence_first": True,
        },
    )
    payload: Any = (
        {"evidence_viewed": viewed_res, "review": review_res}
        if viewed_res is not None
        else review_res
    )
    renderer.emit(
        payload,
        kv=[
            ("Finding", args.fid),
            ("Status", args.status),
            ("Reviewer", args.reviewer),
            ("Note", args.note or "-"),
        ],
    )
    return 0


def cmd_finding_retest(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    body: dict[str, Any] = {
        "finding_id": args.fid,
        "status": args.status,
        "note": args.note or "",
        "updated_by": args.by,
    }
    if args.run_id:
        body["retest_run_id"] = args.run_id
    data = client.post(f"/api/projects/{pid}/outcomes/retest", json_body=body)
    renderer.emit(
        data,
        kv=[
            ("Finding", args.fid),
            ("Retest Status", args.status),
            ("Run ID", args.run_id or "-"),
            ("Updated By", args.by),
        ],
    )
    return 0


def cmd_finding_export(args, client: ApiClient, renderer: OutputRenderer) -> int:
    pid = quote_segment(args.pid)
    fid = quote_segment(args.fid)
    text = client.get(
        f"/api/projects/{pid}/findings/{fid}/report",
        expect="text",
    )
    renderer.write_text_output(
        text or "",
        args.output,
        structured_payload={
            "project_id": args.pid,
            "finding_id": args.fid,
            "markdown": text or "",
        },
    )
    return 0
