"""Cross-namespace project list and homepage statistics, for read-only views.

Execution repositories keep their namespace filter; these projections deliberately
include historical projects and mark foreign owners as read-only.
"""

from sqlalchemy import case, func, or_, select

from cyber_agent.core.projects.models import Project
from cyber_agent.persistence.database import row_model
from cyber_agent.persistence.tables import projects, security_findings


def visible_projects(
    database,
    *,
    project_type=None,
    limit=100,
    offset=0,
    q=None,
    order="created",
    status=None,
    enrich_rows=None,
):
    # View-only query. Core repositories/coordinators retain their namespace filter.
    query = select(projects)
    if project_type is not None:
        query = query.where(projects.c.project_type == project_type.value)
    if status is not None:
        query = query.where(projects.c.status == status.value)
    if q:
        needle = f"%{q.lower()}%"
        query = query.where(
            or_(
                func.lower(projects.c.title).like(needle),
                func.lower(projects.c.id).like(needle),
            )
        )
    if order == "home":
        # Mirror the homepage ranking: live work first, newest within a rank.
        query = query.order_by(
            case(
                (projects.c.status == "active", 0),
                (projects.c.status == "verifying", 0),
                (projects.c.status == "initializing", 0),
                (projects.c.status == "waiting", 1),
                (projects.c.status == "paused", 2),
                (projects.c.status == "failed", 3),
                (projects.c.status == "timed_out", 4),
                (projects.c.status == "completed", 5),
                else_=9,
            ),
            projects.c.created_at.desc(),
            projects.c.id,
        )
    else:
        query = query.order_by(projects.c.created_at, projects.c.id)
    # Count, page and all batched summaries must describe the same revision.
    with database.snapshot() as conn:
        total = conn.execute(
            select(func.count()).select_from(query.order_by(None).subquery())
        ).scalar_one()
        rows = conn.execute(query.offset(offset).limit(limit)).mappings().all()
        timed = [row["id"] for row in rows if row["status"] == "timed_out"]
        finding_counts = dict(conn.execute(
            select(security_findings.c.project_id, func.count()).where(
                security_findings.c.project_id.in_(timed)
            ).group_by(security_findings.c.project_id)
        ).all()) if timed else {}
        items = [
            {
                **row_model(Project, row).model_dump(mode="json"),
                "namespace": row["namespace"],
                **(
                    {"finding_count": finding_counts.get(row["id"], 0)}
                    if row["status"] == "timed_out"
                    else {}
                ),
                "read_only": row["namespace"] != database.namespace,
            }
            for row in rows
        ]
        if enrich_rows is not None and items:
            items = enrich_rows(conn, items)
        return items, total


ACTIVE_STATUSES = ("active", "initializing", "verifying")


def project_summary_counts(database):
    """Homepage scenario cards, matching the frontend's per-scenario stats."""
    with database.connection() as conn:
        rows = conn.execute(
            select(
                projects.c.project_type,
                projects.c.status,
                func.count(),
            ).group_by(projects.c.project_type, projects.c.status)
        ).all()
    scenarios = {}
    for project_type, status, count in rows:
        entry = scenarios.setdefault(
            project_type,
            {
                "total": 0,
                "active": 0,
                "waiting": 0,
                "completed": 0,
                "failed": 0,
                "timed_out": 0,
                "paused": 0,
            },
        )
        entry["total"] += count
        if status in ACTIVE_STATUSES:
            entry["active"] += count
        elif status in {"waiting", "completed", "failed", "paused", "timed_out"}:
            # Any scenario with a project timeout can report timed_out.
            entry[status] = entry.get(status, 0) + count
    return {"scenarios": scenarios}
