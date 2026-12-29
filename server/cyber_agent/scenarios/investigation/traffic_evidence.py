"""Recorded traffic as immutable Finding evidence.

Binding copies the exchange: metadata and heads into MySQL, full bodies by
SHA-256 into ``<CYBER_AGENT_DATA_DIR>/traffic-evidence/<project_id>/``. Reads
verify the hash, so a snapshot stays readable after the project's recorded
traffic is gone and can never be changed silently. Binding runs inside the
caller's transaction: one invalid reference fails the whole call.
"""

import hashlib
import os
import shutil
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from sqlalchemy import func, insert, select

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import traffic
from cyber_agent.scenarios.investigation.fgs.kinds import CONCLUDE_KINDS, EXECUTE_KINDS
from cyber_agent.scenarios.investigation.finding_verification import (
    check_quotes,
    downgrade_reason,
    raise_verification,
)
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.prompting import tool_description

MAX_REFS = 16
MAX_HEAD = 60_000  # MySQL TEXT holds 64KiB.
MAX_NOTE = 1000
T = t.investigation_finding_traffic


class TrafficRef(StrictModel):
    traffic_id: str = Field(pattern=traffic.EXCHANGE_ID, description="traffic_search 返回的 id")
    role: Literal["baseline", "proof", "verification", "supporting"] = Field(
        default="supporting",
        description="baseline 正常对照；proof 漏洞证明；verification 补充验证；supporting 辅助证据",
    )
    note: str = Field(default="", max_length=1000, description="这条流量证明了什么")


def unique_refs(refs):
    if len({ref.traffic_id for ref in refs}) != len(refs):
        raise ValueError("traffic_refs must not repeat a traffic_id")
    return refs


class TrafficQuote(StrictModel):
    traffic_id: str = Field(pattern=traffic.EXCHANGE_ID, description="本次 traffic_refs 中的流量 id")
    quote: str = Field(min_length=1, max_length=500, description="该流量响应中逐字出现的片段")


class BindFindingTraffic(StrictModel):
    finding_id: int = Field(ge=1, description="本项目已有 Finding 的编号")
    traffic_refs: list[TrafficRef] = Field(min_length=1, max_length=MAX_REFS)
    poe_level: Literal[3, 4] | None = Field(
        default=None,
        description="可选：补证后达到的实证等级；与 evidence_quotes 一起提供时尝试把 Finding 升为 verified",
    )
    evidence_quotes: list[TrafficQuote] = Field(
        default_factory=list, max_length=16,
        description="可选：引用本次补绑的 proof/verification 流量响应原文，用于升级验证状态",
    )

    @model_validator(mode="after")
    def distinct(self):
        unique_refs(self.traffic_refs)
        cited = {ref.traffic_id for ref in self.traffic_refs}
        if any(quote.traffic_id not in cited for quote in self.evidence_quotes):
            raise ValueError("evidence_quotes may cite only this call's traffic_refs")
        if bool(self.evidence_quotes) != (self.poe_level is not None):
            raise ValueError("poe_level and evidence_quotes go together to request a verification upgrade")
        return self


def live_tool_specs(kind):
    if traffic.root() is None or kind not in EXECUTE_KINDS | CONCLUDE_KINDS:
        return []
    return [{"name": "bind_finding_traffic", "description": tool_description("bind_finding_traffic"),
             "input_schema": BindFindingTraffic.model_json_schema()}]


def evidence_dir(project_id) -> Path:
    return Path(os.getenv("CYBER_AGENT_DATA_DIR", "data")) / "traffic-evidence" / project_id


def remove_project(project_id):
    shutil.rmtree(evidence_dir(project_id), ignore_errors=True)


def _store(project_id, body: bytes) -> str:
    digest = hashlib.sha256(body).hexdigest()
    path = evidence_dir(project_id) / digest[:2] / digest
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        staged = path.with_name(digest + ".part")
        with staged.open("wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        staged.replace(path)
    return digest


def body(project_id, digest, length) -> bytes:
    """A snapshot body, verified against its recorded hash and length."""
    if length == 0:
        return b""
    try:
        data = (evidence_dir(project_id) / digest[:2] / digest).read_bytes()
    except FileNotFoundError:
        raise repo.SolvingConflict("流量证据正文缺失") from None
    if len(data) != length or hashlib.sha256(data).hexdigest() != digest:
        raise repo.SolvingConflict("流量证据正文校验失败")
    return data


def bind(conn, project_id, finding_id, refs, run_id, *, exchanges=None):
    """Append snapshots in order; a traffic_id already bound keeps its row.

    ``exchanges`` holds full exchanges the caller already read, by traffic_id."""
    if not refs:
        return []
    existing = set(conn.execute(
        select(T.c.traffic_id).where(T.c.project_id == project_id, T.c.finding_id == finding_id)
    ).scalars())
    position = conn.scalar(
        select(func.coalesce(func.max(T.c.position), 0)).where(
            T.c.project_id == project_id, T.c.finding_id == finding_id
        )
    )
    bound = []
    for ref in refs:
        if ref.traffic_id in existing:
            bound.append({"traffic_id": ref.traffic_id, "added": False})
            continue
        item = (exchanges or {}).get(ref.traffic_id) or traffic.exchange(
            project_id, ref.traffic_id, full=True
        )
        if exchanges is not None:
            exchanges[ref.traffic_id] = item  # Reused by quote checks after binding.
        if len(item["req_head"]) > MAX_HEAD or len(item["resp_head"]) > MAX_HEAD:
            raise repo.SolvingConflict(f"流量 {ref.traffic_id} 的头部过大，无法作为证据")
        # A body the gateway did not keep whole is bound as what it is, and says so.
        gaps = [
            f"{label}{note}"
            for key, label in (("req", "请求"), ("resp", "响应"))
            if (note := traffic.incomplete_note(item, key))
        ]
        suffix = "".join(f"\n[快照不完整：{gap}]" for gap in gaps)
        note = ref.note[: MAX_NOTE - len(suffix)] + suffix  # The column holds 1000.
        position += 1
        conn.execute(insert(T).values(
            project_id=project_id, finding_id=finding_id, position=position,
            traffic_id=ref.traffic_id, evidence_role=ref.role, evidence_note=note,
            run_id=run_id, captured_at=item["ts"], http_method=item["method"][:32],
            url=item["url"][:2048], http_status=item["status"],
            content_type=(item["content_type"] or "")[:255],
            request_head=item["req_head"], request_sha256=_store(project_id, item["req_body"]),
            request_bytes=len(item["req_body"]),
            response_head=item["resp_head"], response_sha256=_store(project_id, item["resp_body"]),
            response_bytes=len(item["resp_body"]),
            created_at=utc_now(),
        ))
        existing.add(ref.traffic_id)
        bound.append({"traffic_id": ref.traffic_id, "added": True, "position": position,
                      "role": ref.role, **({"incomplete": gaps} if gaps else {})})
    return bound


def bind_existing(conn, project, run, arguments):
    """bind_finding_traffic: add evidence to a Finding of this project."""
    args = BindFindingTraffic.model_validate(arguments)
    if conn.scalar(select(t.investigation_finding_context.c.finding_id).where(
        t.investigation_finding_context.c.project_id == project.id,
        t.investigation_finding_context.c.finding_id == args.finding_id,
    )) is None:
        raise repo.SolvingConflict(f"本项目没有 Finding {args.finding_id}")
    exchanges = {}
    bound = bind(conn, project.id, args.finding_id, args.traffic_refs, run.run_id, exchanges=exchanges)
    receipt = {"saved": True, "finding_id": args.finding_id, "traffic": bound}
    if args.evidence_quotes:
        receipt.update(_upgrade(conn, project, args, exchanges))
    return receipt


def _upgrade(conn, project, args, exchanges):
    """Promote the Finding to verified when the new traffic proves it under the
    same rules report_finding applies. Never lowers anything."""
    status = conn.scalar(select(t.security_findings.c.verification_status).where(
        t.security_findings.c.project_id == project.id,
        t.security_findings.c.id == args.finding_id,
    ))
    quotes = check_quotes(
        project.id,
        [{"source": "traffic", "ref": q.traffic_id, "quote": q.quote} for q in args.evidence_quotes],
        {},
        exchanges,
    )
    reason = downgrade_reason(
        {"verification_status": "verified", "poe_level": args.poe_level, "evidence_quotes": quotes},
        traffic_refs=args.traffic_refs,
        require_traffic_proof=True,
    )
    if reason:
        return {"verification_status": status, "upgraded": False, "upgrade_refused": reason}
    raised = raise_verification(conn, project.id, args.finding_id, args.poe_level, "verified")
    return {"verification_status": "verified", "upgraded": raised}


def rows(conn, project_id, finding_id=None):
    query = select(T).where(T.c.project_id == project_id)
    if finding_id is not None:
        query = query.where(T.c.finding_id == finding_id)
    return conn.execute(query.order_by(T.c.finding_id, T.c.position)).mappings().all()


def raw_http(project_id, row, side) -> bytes:
    head = row[f"{side}_head"]
    data = body(project_id, row[f"{side}_sha256"], row[f"{side}_bytes"])
    return head.encode() + b"\n" + data


def listing(conn, project_id, finding_id):
    """Ordered evidence with bounded previews for the Finding detail page."""
    result = []
    for row in rows(conn, project_id, finding_id):
        item = {
            "position": row["position"], "traffic_id": row["traffic_id"],
            "role": row["evidence_role"], "note": row["evidence_note"],
            "method": row["http_method"], "url": row["url"], "status": row["http_status"],
            "captured_at": row["captured_at"],
        }
        try:
            for side in ("request", "response"):
                data = body(project_id, row[f"{side}_sha256"], row[f"{side}_bytes"])
                text, shown = traffic.render(row[f"{side}_head"], data, len(data),
                                             traffic.PREVIEW[side])
                item[side] = text
                item[f"{side}_truncated"] = shown < len(data)
        except repo.SolvingConflict as exc:
            # One damaged snapshot must not hide the Finding; export still fails.
            item.update(request=None, response=None, error=str(exc))
        result.append(item)
    return result


def export_files(conn, project_id):
    """(path, bytes) for every bound snapshot: evidence/<finding_id>/<n>/*.http."""
    for row in rows(conn, project_id):
        root = f"evidence/{row['finding_id']}/{row['position']}/"
        yield root + "request.http", raw_http(project_id, row, "request")
        yield root + "response.http", raw_http(project_id, row, "response")
