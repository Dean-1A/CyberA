"""DAST coverage evidence, separate from facts used to plan an investigation.

The append-only asset observations are the ledger; historical facts are never
deleted or rewritten. All coverage consumers share the same probe requirement.
"""

from sqlalchemy import func, select
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.expression import FunctionElement
from sqlalchemy.types import String

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation.assets.models import EXCLUSION_REASONS

EXCLUSION_CLAIM_PREFIX = "排除结论["
OBS = t.investigation_asset_observations


class AsciiIdentifier(FunctionElement):
    """A text value that can be compared with an ascii_bin identifier column.

    The schema keeps identifiers ascii_bin inside a utf8mb4_bin database, while a value
    read out of a JSON column is utf8mb4_bin, and MySQL refuses to compare the two
    (1267 "Illegal mix of collations"). On MySQL the derived side is converted and the
    indexed identifier column is left alone; on every other dialect (the SQLite unit
    tests) the expression is transparent.
    """

    type = String()
    name = "ascii_identifier"
    inherit_cache = True


@compiles(AsciiIdentifier)
def _transparent(element, compiler, **kw):
    return compiler.process(element.clauses, **kw)


@compiles(AsciiIdentifier, "mysql")
def _converted(element, compiler, **kw):
    return f"(CAST({compiler.process(element.clauses, **kw)} AS CHAR CHARACTER SET ascii) COLLATE ascii_bin)"


# Observation sources that are not a live probe of the target: an exclusion,
# a risk-class disposition (a conclusion), a static material registration, and
# passive gateway traffic ingestion.
NON_PROBE_SOURCES = (
    "agent_exclusion",
    "agent_dimension_outcome",
    "material_surface",
    "passive_traffic",
)

def cited_probe_id():
    """The probe observation an exclusion cites, comparable with identifier columns."""
    return AsciiIdentifier(OBS.c.attributes_json["probe_observation_id"].as_string())


def run_probe(observations):
    # An exclusion must never become the evidence for another exclusion, a
    # dimension disposition is a conclusion, and a static material registration
    # has not touched the live target yet.
    return (
        observations.c.run_id.isnot(None)
        & ~observations.c.run_id.like("system:%")
        & (
            func.coalesce(observations.c.source_kind, "").not_in(NON_PROBE_SOURCES)
        )
    )


def exclusion_rows(project_id):
    return select(OBS).where(
        OBS.c.project_id == project_id,
        OBS.c.source_kind == "agent_exclusion",
    )


def valid_exclusions(project_id):
    probe = OBS.alias("coverage_probe")
    return exclusion_rows(project_id).where(
        OBS.c.run_id.isnot(None),
        ~OBS.c.run_id.like("system:%"),
        OBS.c.attributes_json["reason_code"].as_string().in_(EXCLUSION_REASONS),
        func.length(func.trim(OBS.c.attributes_json["rationale"].as_string())) > 0,
        func.length(func.trim(OBS.c.attributes_json["retest_when"].as_string())) > 0,
        select(probe.c.id)
        .where(
            probe.c.project_id == OBS.c.project_id,
            probe.c.asset_id == OBS.c.asset_id,
            probe.c.id == cited_probe_id(),
            probe.c.pk_id < OBS.c.pk_id,
            run_probe(probe),
        )
        .exists(),
    )


def excluded_assets(project_id):
    return valid_exclusions(project_id).with_only_columns(OBS.c.asset_id)


def verified_assets(project_id):
    f, fa = t.investigation_facts, t.investigation_fact_assets
    return (
        select(fa.c.asset_id)
        .join(f, (f.c.project_id == fa.c.project_id) & (f.c.id == fa.c.fact_id))
        .where(
            f.c.project_id == project_id,
            f.c.withdrawn_at.is_(None),
            ~f.c.claim.startswith(EXCLUSION_CLAIM_PREFIX, autoescape=True),
        )
    )


def covered_assets(project_id):
    return verified_assets(project_id).union(select(excluded_assets(project_id).subquery().c.asset_id))


def intent_exclusions(conn, project_id, intent_id):
    return list(
        conn.execute(
            valid_exclusions(project_id)
            .with_only_columns(OBS.c.id)
            .where(OBS.c.intent_id == intent_id)
            .order_by(OBS.c.pk_id)
        ).scalars()
    )


def ledger_page(
    conn,
    project_id,
    *,
    cursor=0,
    limit=25,
    query=None,
    reason_code=None,
    asset_id=None,
    intent_id=None,
):
    from cyber_agent.scenarios.investigation import repository as repo

    repo.scope(conn, project_id)
    if cursor < 0 or not 1 <= limit <= 100:
        raise ValueError("invalid coverage ledger page bounds")
    a, m = t.investigation_assets, t.investigation_project_assets
    p = OBS.alias("ledger_probe")
    statement = (
        exclusion_rows(project_id)
        .with_only_columns(
            OBS,
            a.c.kind,
            a.c.label,
            m.c.scope_status,
            m.c.role,
            p.c.summary.label("probe_summary"),
            p.c.run_id.label("probe_run_id"),
            p.c.intent_id.label("probe_intent_id"),
            OBS.c.id.in_(
                valid_exclusions(project_id).with_only_columns(OBS.c.id)
            ).label("valid"),
        )
        .join(a, a.c.id == OBS.c.asset_id)
        .join(
            m, (m.c.asset_id == OBS.c.asset_id) & (m.c.project_id == OBS.c.project_id)
        )
        .outerjoin(
            p,
            (p.c.id == cited_probe_id())
            & (p.c.project_id == OBS.c.project_id)
            & (p.c.asset_id == OBS.c.asset_id),
        )
    )
    if query:
        statement = statement.where(a.c.label.contains(query, autoescape=True))
    if reason_code:
        statement = statement.where(
            OBS.c.attributes_json["reason_code"].as_string() == reason_code
        )
    if asset_id:
        statement = statement.where(OBS.c.asset_id == asset_id)
    if intent_id:
        statement = statement.where(OBS.c.intent_id == intent_id)
    total = conn.execute(
        select(func.count()).select_from(statement.subquery())
    ).scalar_one()
    previous_cursor = None
    if cursor:
        previous_cursor = conn.scalar(
            statement.with_only_columns(OBS.c.pk_id)
            .where(OBS.c.pk_id >= cursor)
            .order_by(OBS.c.pk_id.asc())
            .offset(limit)
            .limit(1)
        ) or 0
        statement = statement.where(OBS.c.pk_id < cursor)
    rows = list(
        conn.execute(statement.order_by(OBS.c.pk_id.desc()).limit(limit + 1)).mappings()
    )
    items = []
    for row in rows[:limit]:
        attrs = row["attributes_json"] or {}
        items.append(
            {
                key: row[key]
                for key in (
                    "asset_id",
                    "kind",
                    "label",
                    "scope_status",
                    "role",
                    "run_id",
                    "attempt",
                    "intent_id",
                    "created_at",
                    "valid",
                    "probe_run_id",
                    "probe_intent_id",
                )
            }
            | {
                "observation_id": row["id"],
                **{
                    key: attrs.get(key)
                    for key in (
                        "reason_code",
                        "rationale",
                        "retest_when",
                        "probe_observation_id",
                    )
                },
                "probe_summary": (row["probe_summary"] or "")[:4000],
                "probe_summary_truncated": len(row["probe_summary"] or "") > 4000,
            }
        )
    return {
        "project_id": project_id,
        "items": items,
        "total": total,
        "previous_cursor": previous_cursor,
        "next_cursor": rows[limit - 1]["pk_id"] if len(rows) > limit else None,
        "note": "逐次排除记录保留原始条件；有效排除计入资产覆盖，不代表所有风险均已验证。",
    }


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BASIS_TEXT = 240


def _clip(value):
    text = " ".join(str(value or "").split())
    return text if len(text) <= BASIS_TEXT else text[: BASIS_TEXT - 1] + "…"


def coverage_basis(conn, project_id, asset_ids):
    """How each listed asset is covered, so a ledger row can say it in place.

    Three batched reads for the visible page: the newest live verification
    Fact (and the Step that produced it), the newest probe-backed exclusion,
    and the most severe linked Finding. Counts come with each so the row can
    say "and N more" without loading them.
    """
    ids = list(dict.fromkeys(asset_ids))
    basis = {asset_id: {"facts": None, "exclusion": None, "findings": None} for asset_id in ids}
    if not ids:
        return basis
    f, fa, intents = t.investigation_facts, t.investigation_fact_assets, t.investigation_intents
    facts = conn.execute(
        select(fa.c.asset_id, f.c.id, f.c.claim, f.c.created_at)
        .join(f, (f.c.project_id == fa.c.project_id) & (f.c.id == fa.c.fact_id))
        .where(
            fa.c.project_id == project_id,
            fa.c.asset_id.in_(ids),
            f.c.withdrawn_at.is_(None),
            ~f.c.claim.startswith(EXCLUSION_CLAIM_PREFIX, autoescape=True),
        )
        .order_by(f.c.pk_id.desc())
    ).mappings().all()
    latest_fact_ids = set()
    for row in facts:
        entry = basis[row["asset_id"]]
        if entry["facts"] is None:
            entry["facts"] = {"count": 0, "latest": {
                "id": row["id"], "claim": _clip(row["claim"]),
                "created_at": row["created_at"], "intent_id": None,
            }}
            latest_fact_ids.add(row["id"])
        entry["facts"]["count"] += 1
    if latest_fact_ids:
        # A Step records the Facts it produced as "product" edges; older rows
        # may only carry the single to_fact_id.
        edges = t.investigation_intent_edges
        producers = dict(conn.execute(
            select(intents.c.to_fact_id, intents.c.id).where(
                intents.c.project_id == project_id, intents.c.to_fact_id.in_(latest_fact_ids)
            )
        ).all())
        producers.update(conn.execute(
            select(edges.c.fact_id, edges.c.intent_id).where(
                edges.c.project_id == project_id,
                edges.c.edge_role == "product",
                edges.c.fact_id.in_(latest_fact_ids),
            )
        ).all())
        for entry in basis.values():
            if entry["facts"]:
                latest = entry["facts"]["latest"]
                latest["intent_id"] = producers.get(latest["id"])

    exclusions = conn.execute(
        valid_exclusions(project_id)
        .with_only_columns(OBS.c.asset_id, OBS.c.id, OBS.c.intent_id, OBS.c.attributes_json, OBS.c.created_at)
        .where(OBS.c.asset_id.in_(ids))
        .order_by(OBS.c.pk_id.desc())
    ).mappings().all()
    for row in exclusions:
        entry = basis[row["asset_id"]]
        if entry["exclusion"] is None:
            attributes = row["attributes_json"] or {}
            entry["exclusion"] = {
                "observation_id": row["id"], "intent_id": row["intent_id"],
                "reason_code": attributes.get("reason_code"),
                "rationale": _clip(attributes.get("rationale")),
                "created_at": row["created_at"],
            }

    findings, links = t.security_findings, t.investigation_finding_assets
    linked = conn.execute(
        select(links.c.asset_id, findings.c.id, findings.c.title, findings.c.severity)
        .join(findings, (findings.c.project_id == links.c.project_id) & (findings.c.id == links.c.finding_id))
        .where(links.c.project_id == project_id, links.c.asset_id.in_(ids))
    ).mappings().all()
    for row in linked:
        entry = basis[row["asset_id"]]
        top = {"id": row["id"], "title": _clip(row["title"]), "severity": row["severity"]}
        if entry["findings"] is None:
            entry["findings"] = {"count": 0, "top": top}
        current = entry["findings"]["top"]
        if SEVERITY_RANK.get(top["severity"], 9) < SEVERITY_RANK.get(current["severity"], 9):
            entry["findings"]["top"] = top
        entry["findings"]["count"] += 1

    material_rows = conn.execute(
        select(
            OBS.c.asset_id,
            OBS.c.id,
            OBS.c.intent_id,
            OBS.c.summary,
            OBS.c.attributes_json,
            OBS.c.created_at,
        )
        .where(
            OBS.c.project_id == project_id,
            OBS.c.asset_id.in_(ids),
            OBS.c.source_kind == "material_surface",
        )
        .order_by(OBS.c.pk_id.desc())
    ).mappings().all()
    for row in material_rows:
        entry = basis[row["asset_id"]]
        if "material" not in entry:
            attributes = row["attributes_json"] or {}
            entry["material"] = {
                "observation_id": row["id"],
                "intent_id": row["intent_id"],
                "summary": _clip(row["summary"]),
                "material_ref": attributes.get("material_ref"),
                "created_at": row["created_at"],
            }
    return basis
