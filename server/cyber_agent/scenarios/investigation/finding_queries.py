from sqlalchemy import func, select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.security.repository import (
    FINDING_SUMMARY_COLUMNS,
    SecurityRepository,
    require_product,
)


def listing(
    conn,
    project_id,
    *,
    limit=100,
    offset=0,
    severity=None,
    threat_class=None,
    asset_id=None,
    fact_id=None,
    intent_id=None,
    query=None,
):
    project, _ = repo.scope(conn, project_id)
    project.require_capability("findings")
    f = t.security_findings
    context = t.investigation_finding_context
    statement = (
        select(*FINDING_SUMMARY_COLUMNS)
        .join(context, context.c.finding_id == f.c.id)
        .where(f.c.project_id == project_id, context.c.project_id == project_id)
    )
    for name, value in (
        ("severity", severity),
        ("threat_class", threat_class),
    ):
        if value:
            statement = statement.where(f.c[name] == value)
    if query:
        statement = statement.where(f.c.title.contains(query, autoescape=True))
    for value, table, column in (
        (asset_id, t.investigation_finding_assets, "asset_id"),
        (fact_id, t.investigation_finding_facts, "fact_id"),
        (intent_id, t.investigation_finding_occurrences, "intent_id"),
    ):
        if value:
            statement = statement.where(
                select(table.c.pk_id)
                .where(
                    table.c.project_id == project_id,
                    table.c.finding_id == f.c.id,
                    table.c[column] == value,
                )
                .exists()
            )
    total = conn.execute(
        select(func.count()).select_from(statement.subquery())
    ).scalar_one()
    rows = conn.execute(
        statement.order_by(f.c.id).limit(limit).offset(offset)
    ).mappings()
    return {
        "items": [{"project_id": project_id, **repo.public_row(row)} for row in rows],
        "total": total,
        "next_offset": offset + limit if offset + limit < total else None,
    }


def occurrences(conn, project_id, finding_id, *, offset=0, limit=20):
    require_product(conn, project_id, "findings")
    SecurityRepository().get_finding(conn, project_id, finding_id)
    table = t.investigation_finding_occurrences
    rows = list(
        conn.execute(
            select(
                table.c.pk_id.label("id"),
                table.c.run_id,
                table.c.attempt,
                table.c.intent_id,
                table.c.goal_id,
                table.c.report_ref,
                table.c.created_at,
            )
            .where(table.c.project_id == project_id, table.c.finding_id == finding_id)
            .order_by(table.c.pk_id)
            .limit(limit + 1)
            .offset(offset)
        ).mappings()
    )
    return {
        "items": [dict(row) for row in rows[:limit]],
        "next_offset": offset + limit if len(rows) > limit else None,
    }
