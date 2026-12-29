"""Scoped project evidence readers and report validation for Pi report Runs."""

import base64
import json
import re

from fastapi.encoders import jsonable_encoder
from sqlalchemy import Numeric, cast, func, literal, select

from cyber_agent.persistence import tables as t
from cyber_agent.reports import artifacts
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import traffic, traffic_evidence

TRAFFIC_ARGUMENT = (
    rf"^([1-9][0-9]{{0,19}})/({traffic.EXCHANGE_ID.strip('^$')})/(request|response)$"
)


def redact_text(text):
    """Opt-in report-material redaction; project evidence itself stays verbatim."""
    text = re.sub(
        r"(?im)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n]+",
        r"\1: [REDACTED]",
        text,
    )
    return re.sub(
        r"(?i)([\"']?(?:password|access_token|refresh_token|api_key|secret)[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,}&]+)",
        r"\1[REDACTED]",
        text,
    )


def scrub(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


def encode(value, *, redact=False):
    return json.dumps(jsonable_encoder(scrub(value) if redact else value), ensure_ascii=False)


def _facts_query(conn, project_id):
    return select(t.investigation_facts).where(t.investigation_facts.c.project_id == project_id)


def overview(conn, project_id):
    """Counts only: the agent decides which material to read.

    get_project enforces namespace ownership; direct table reads would
    otherwise expose other business environments' projects.
    """
    from cyber_agent.core.projects.repository import get_project

    project = get_project(conn, project_id)
    counts = {
        "findings": conn.execute(
            select(func.count()).select_from(t.security_findings).where(
                t.security_findings.c.project_id == project_id
            )
        ).scalar_one(),
        "facts": conn.execute(
            select(func.count()).select_from(t.investigation_facts).where(
                t.investigation_facts.c.project_id == project_id
            )
        ).scalar_one(),
    }
    summary = {
        "project": {
            "id": project.id, "title": project.title,
            "status": project.status,
            "project_type": project.project_type,
        },
        **counts,
    }
    return summary


def page(body, offset=0, limit=None):
    shown = body[offset:offset + limit if limit is not None else None]
    next_offset = offset + len(shown)
    return {
        "offset": offset, "total_chars": len(body), "content": shown,
        "next_offset": next_offset if next_offset < len(body) else None,
    }


def read_material(conn, project_id, name, argument, *, redact=False):
    clean = scrub if redact else lambda value: value

    def encode_material(value):
        return encode(value, redact=redact)

    from cyber_agent.core.projects.repository import get_project

    project = get_project(conn, project_id)  # namespace ownership, same as overview
    if name == "PROJECT":
        detail = repo.detail(conn, project_id)
        return encode_material({
            "project": {
                "id": project.id, "title": project.title, "status": project.status,
                "project_type": project.project_type,
            },
            **{key: detail[key] for key in (
                "origin", "phase", "active_goal_id", "goals", "subgoals", "hints",
            )},
            **({"deadline_summary": detail["deadline_summary"]} if "deadline_summary" in detail else {}),
            "steps": detail["intents"],
            "facts": [{
                "id": fact["id"], "claim": fact["claim"], "withdrawn_at": fact.get("withdrawn_at"),
            } for fact in detail["facts"]],
        })
    if name == "FINDINGS":
        offset = max(0, int(argument or 0))
        rows = conn.execute(
            select(
                t.security_findings.c.id, t.security_findings.c.title,
                t.security_findings.c.severity, t.security_findings.c.verification_status,
            ).where(t.security_findings.c.project_id == project_id)
            .order_by(t.security_findings.c.id)
            .offset(offset)
        ).mappings().all()
        lines = [f"{r['id']} | {r['severity']} | {r['verification_status']} | {clean(r['title'])}" for r in rows]
        header = f"findings offset={offset}："
        return header + "\n" + "\n".join(lines) if lines else header + " 没有更多。"
    if name == "FINDING":
        row = conn.execute(
            select(t.security_findings).where(
                (t.security_findings.c.project_id == project_id)
                & (t.security_findings.c.id == int(argument))
            )
        ).mappings().first()
        if row is None:
            return clean(f"finding {argument} 不存在。")
        context = conn.execute(select(t.investigation_finding_context.c.details_json).where(
            t.investigation_finding_context.c.project_id == project_id,
            t.investigation_finding_context.c.finding_id == row["id"],
        )).scalar_one_or_none()
        occurrences = conn.execute(select(t.investigation_finding_occurrences).where(
            t.investigation_finding_occurrences.c.project_id == project_id,
            t.investigation_finding_occurrences.c.finding_id == row["id"],
        ).order_by(t.investigation_finding_occurrences.c.pk_id)).mappings().all()
        trajectory_sources = []
        seen_sources = set()
        for source in [context if isinstance(context, dict) else {}, *occurrences]:
            run_id, attempt = source.get("run_id"), source.get("attempt")
            if run_id and (run_id, attempt) not in seen_sources:
                seen_sources.add((run_id, attempt))
                trajectory_sources.append({
                    "run_id": run_id, "attempt": attempt,
                    "step_id": source.get("intent_id"), "goal_id": source.get("goal_id"),
                })
        material = {
            "finding": dict(row), "context": context,
            "occurrences": [repo.public_row(item) for item in occurrences],
            "trajectory_sources": trajectory_sources,
        }
        if "recorded_egress" in project.capabilities:
            bindings = t.investigation_finding_traffic.c
            refs = conn.execute(select(
                bindings.position, bindings.traffic_id, bindings.evidence_role.label("role"),
                bindings.evidence_note.label("note"), bindings.http_method.label("method"),
                bindings.http_status.label("status"), bindings.url,
            ).where(bindings.project_id == project_id, bindings.finding_id == row["id"])
             .order_by(bindings.position)).mappings()
            material["traffic_evidence"] = [dict(ref) for ref in refs]
        return encode_material(material)
    if name == "TRAFFIC" and "recorded_egress" in project.capabilities:
        match = re.fullmatch(TRAFFIC_ARGUMENT, argument)
        if not match:
            raise ValueError("TRAFFIC argument 应为 <finding_id>/<traffic_id>/<request 或 response>")
        finding_id, traffic_id, side = match.groups()
        bindings = t.investigation_finding_traffic
        # The ID column is unsigned BIGINT on MySQL. Bind as decimal text and
        # cast the parameter exactly; SQLite cannot bind unsigned 64-bit ints.
        row = conn.execute(select(bindings).where(
            bindings.c.project_id == project_id,
            bindings.c.finding_id == cast(literal(finding_id), Numeric(20, 0)),
            bindings.c.traffic_id == traffic_id,
        )).mappings().one_or_none()
        if row is None:
            return "本项目的该 Finding 未绑定这条流量。"
        return clean(traffic_evidence.raw_http(project_id, row, side).decode("utf-8", errors="replace"))
    if name == "FACTS":
        like = f"%{argument.strip()}%"
        rows = conn.execute(
            _facts_query(conn, project_id).where(
                t.investigation_facts.c.claim.like(like)
                | t.investigation_facts.c.evidence.like(like)
            ).order_by(t.investigation_facts.c.id)
        ).mappings().all()
        lines = [
            f"{r['id']} | {'withdrawn' if r.get('withdrawn_at') else 'active'} | {clean(r['claim'])}"
            for r in rows
        ]
        header = f"facts 搜索“{clean(argument)}”："
        return header + "\n" + "\n".join(lines) if lines else header + " 无匹配。"
    if name == "FACT":
        row = conn.execute(
            _facts_query(conn, project_id).where(t.investigation_facts.c.id == argument.strip())
        ).mappings().first()
        if row is None:
            return clean(f"fact {argument} 不存在。")
        from cyber_agent.scenarios.investigation.assets.service import fact_refs

        producer_steps = conn.execute(select(
            t.investigation_intents.c.goal_id, t.investigation_intent_edges.c.intent_id,
        ).select_from(t.investigation_intent_edges.join(t.investigation_intents,
            (t.investigation_intents.c.project_id == t.investigation_intent_edges.c.project_id)
            & (t.investigation_intents.c.id == t.investigation_intent_edges.c.intent_id),
        )).where(
            t.investigation_intent_edges.c.project_id == project_id,
            t.investigation_intent_edges.c.fact_id == row["id"],
            t.investigation_intent_edges.c.edge_role == "product",
        )).mappings().all()
        return encode_material({
            **repo.public_row(row), **fact_refs(conn, project_id, row["id"]),
            "producer_steps": [{"goal_id": s["goal_id"], "step_id": s["intent_id"]} for s in producer_steps],
        })
    if name in {"ASSETS", "ASSET"}:
        from cyber_agent.scenarios.investigation.assets import queries

        query = queries.base(project_id)
        if name == "ASSET":
            row = conn.execute(query.where(queries.A.c.id == argument.strip())).mappings().first()
            if row is None:
                return clean(f"asset {argument} 不存在。")
            observations = conn.execute(select(queries.OBS).where(
                queries.OBS.c.project_id == project_id, queries.OBS.c.asset_id == row["id"],
            ).order_by(queries.OBS.c.pk_id)).mappings().all()
            return encode_material({
                "asset": queries.view(row),
                "observations": [repo.public_row(item) for item in observations],
            })
        if argument.strip():
            query = query.where(queries.A.c.kind == argument.strip())
        return encode_material([queries.view(row) for row in conn.execute(
            query.order_by(queries.A.c.id)
        ).mappings()])
    if name == "FILE":
        relative = argument.strip()
        if not relative.startswith("report/") or relative.count("/") < 2:
            raise ValueError("FILE argument 应为 report/<此前报告Run末段ID>/<附件名>")
        from cyber_agent.persistence.scope import namespace
        _, generation, filename = relative.split("/", 2)
        try:
            item, content = artifacts.read_artifact(
                project_id, f"{project_id}/report/{generation}", filename, namespace=namespace(conn)
            )
        except LookupError:
            raise ValueError("指定的报告附件不存在。") from None
        try:
            return clean(content.decode("utf-8"))
        except UnicodeDecodeError:
            preview_bytes = content[:4096]
            return encode_material({
                "binary": True,
                "name": item["name"],
                "bytes": len(content),
                "sha256": item["sha256"],
                "source": item.get("source", ""),
                "encoding": "base64",
                "base64_preview": base64.b64encode(preview_bytes).decode("ascii"),
                "truncated": len(content) > len(preview_bytes),
            })
    raise ValueError(f"unknown directive {name}")


def validate_markdown(text):
    """Conservative structural gate, not a claim of factual verification."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty report")
    lines = text.splitlines()
    headings = [line for line in lines if re.match(r"^#{1,6}\s+\S", line)]
    body = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith(("#", "```", "~~~"))]
    if len(headings) < 2 or len(body) < 2 or len("".join(body)) < 160:
        raise ValueError("model did not produce a substantive Markdown report")
    return text


def validate_report(text, profile=None):
    validate_markdown(text)
    if profile is not None:
        from cyber_agent.reports.profiles import validate_submission

        validate_submission(text, profile)
    return text
