"""Bounded SQL inventory and topology reads; no independent graph database."""

from sqlalchemy import func, or_, select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import risk_coverage
from cyber_agent.scenarios.investigation.assets.coverage import (
    EXCLUSION_CLAIM_PREFIX,
    coverage_basis,
    covered_assets,
    excluded_assets,
    exclusion_rows,
    verified_assets,
)
from cyber_agent.scenarios.investigation.assets.service import (
    require_assets,
    revision,
)

A = t.investigation_assets
M = t.investigation_project_assets
OBS = t.investigation_asset_observations
R = t.investigation_asset_relations


def base(project_id):
    return (
        select(
            A,
            M.c.pk_id.label("cursor"),
            M.c.role,
            M.c.scope_status,
            M.c.host_asset_id,
            M.c.root_asset_id,
            M.c.domain_level,
            M.c.first_seen_at,
            M.c.last_seen_at,
        )
        .join(M, M.c.asset_id == A.c.id)
        .where(M.c.project_id == project_id)
    )


def tested_assets(project_id):
    """Project test Facts and probe-backed exclusion ledger entries."""
    return covered_assets(project_id)


def _coverage_facts():
    """Live Fact/asset links for cross-project reads (peer "tested").

    Withdrawn Facts and exclusion-prefixed claims never count, as in
    coverage.verified_assets. Project-local coverage uses coverage.covered_assets.
    """
    links = t.investigation_fact_assets
    facts = t.investigation_facts
    excluded = facts.c.claim.like(EXCLUSION_CLAIM_PREFIX + "%")
    return (
        select(links.c.project_id, links.c.asset_id, facts.c.created_at)
        .select_from(links)
        .join(facts, (facts.c.project_id == links.c.project_id) & (facts.c.id == links.c.fact_id))
        .where(facts.c.withdrawn_at.is_(None), ~excluded)
        .subquery()
    )


def view(row):
    return {
        key: value
        for key, value in dict(row).items()
        if key not in {"pk_id", "identity_digest", "namespace", "identity_json"}
    } | {"identity": row["identity_json"]}


def page(
    conn,
    project_id,
    *,
    kind=None,
    dimension=None,
    group_id=None,
    query=None,
    scope_status=None,
    intent_id=None,
    fact_id=None,
    cursor=0,
    limit=50,
    with_summary=True,
    coverage_status=None,
    risk=None,
):
    repo.scope(conn, project_id)
    if not 1 <= limit <= 100 or cursor < 0:
        raise ValueError("invalid asset page bounds")
    statement = base(project_id)
    if coverage_status is not None:
        verified = A.c.id.in_(verified_assets(project_id))
        valid_exclusion = A.c.id.in_(excluded_assets(project_id))
        history = A.c.id.in_(exclusion_rows(project_id).with_only_columns(OBS.c.asset_id))
        statement = statement.add_columns(
            verified.label("has_verification_fact"),
            valid_exclusion.label("has_valid_exclusion"),
            history.label("has_exclusion_record"),
        )
        if coverage_status == "verified":
            statement = statement.where(verified)
        elif coverage_status == "excluded":
            statement = statement.where(or_(valid_exclusion, history))
        elif coverage_status == "pending":
            statement = statement.where(M.c.scope_status == "in_scope", ~verified, ~valid_exclusion)
        elif coverage_status == "material":
            statement = statement.where(
                M.c.scope_status == "in_scope",
                M.c.role == "material",
                ~verified,
                ~valid_exclusion,
            )
    if risk in {"recorded", "gaps"}:
        # Assets whose current risk-coverage entries match the filter.
        statement = statement.where(A.c.id.in_({
            entry["asset_id"] for entry in risk_coverage.current(conn, project_id)
            if risk == "recorded" or risk_coverage.entry_gap(entry)
        }))
    if kind:
        statement = statement.where(A.c.kind == kind)
    if dimension in {"root_domain", "subdomain"}:
        statement = statement.where(A.c.kind == "domain")
        statement = statement.where(
            M.c.domain_level == "root"
            if dimension == "root_domain"
            else or_(M.c.domain_level.is_(None), M.c.domain_level != "root")
        )
    elif dimension:
        statement = statement.where(A.c.kind == dimension)
    if group_id:
        require_assets(conn, project_id, [group_id])
        statement = statement.where(
            or_(
                M.c.root_asset_id == group_id,
                M.c.host_asset_id == group_id,
                M.c.asset_id == group_id,
            )
        )
    if query:
        statement = statement.where(A.c.label.contains(query, autoescape=True))
    if scope_status:
        statement = statement.where(M.c.scope_status == scope_status)
    for value, table, column in (
        (intent_id, t.investigation_intent_assets, "intent_id"),
        (fact_id, t.investigation_fact_assets, "fact_id"),
    ):
        if value:
            statement = statement.where(
                select(table.c.pk_id)
                .where(
                    table.c.project_id == project_id,
                    table.c.asset_id == A.c.id,
                    table.c[column] == value,
                )
                .exists()
            )
    total = conn.execute(
        select(func.count()).select_from(statement.subquery())
    ).scalar_one()
    rows = list(
        conn.execute(
            statement.where(M.c.pk_id > cursor).order_by(M.c.pk_id).limit(limit + 1)
        ).mappings()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    items = [view(row) for row in rows]
    if coverage_status is not None:
        # Ledger rows say how each asset is covered without another request.
        basis = coverage_basis(conn, project_id, [item["id"] for item in items])
        for item in items:
            item["coverage_basis"] = basis[item["id"]]
    if risk is not None:
        entries = risk_coverage.by_asset(conn, project_id, [item["id"] for item in items])
        for item in items:
            item["risk_coverage"] = entries.get(item["id"], [])
    for item in items if with_summary else []:
        # One bounded query per visible asset, never a full-project observation load.
        observation = (
            conn.execute(
                select(OBS.c.summary, OBS.c.attributes_json)
                .where(OBS.c.project_id == project_id, OBS.c.asset_id == item["id"])
                .order_by(OBS.c.pk_id.desc())
                .limit(1)
            )
            .mappings()
            .first()
        )
        item["latest_observation"] = dict(observation) if observation else None
        item["finding_count"] = conn.execute(
            select(func.count())
            .select_from(t.investigation_finding_assets)
            .where(
                t.investigation_finding_assets.c.project_id == project_id,
                t.investigation_finding_assets.c.asset_id == item["id"],
            )
        ).scalar_one()
    result = {
        "project_id": project_id,
        "asset_revision": revision(conn, project_id),
        "items": items,
        "total": total,
        "next_cursor": rows[-1]["cursor"] if more else None,
    }
    if coverage_status is not None:
        result["previous_cursor"] = None
        if cursor:
            candidates = statement.where(M.c.pk_id <= cursor).subquery()
            result["previous_cursor"] = conn.scalar(
                select(candidates.c.cursor).order_by(candidates.c.cursor.desc()).offset(limit).limit(1)
            ) or 0
    return result


def summary(conn, project_id):
    repo.scope(conn, project_id)
    counts = {
        row[0]: row[1]
        for row in conn.execute(
            select(A.c.kind, func.count())
            .join(M, M.c.asset_id == A.c.id)
            .where(M.c.project_id == project_id)
            .group_by(A.c.kind)
        )
    }
    roots = conn.execute(
        select(func.count())
        .select_from(M)
        .where(M.c.project_id == project_id, M.c.domain_level == "root")
    ).scalar_one()
    scopes = {
        row[0]: row[1]
        for row in conn.execute(
            select(M.c.scope_status, func.count())
            .where(M.c.project_id == project_id)
            .group_by(M.c.scope_status)
        )
    }
    return {
        "project_id": project_id,
        "asset_revision": revision(conn, project_id),
        "total": sum(counts.values()),
        "by_kind": counts,
        "root_domains": roots,
        "subdomains": counts.get("domain", 0) - roots,
        "by_scope": scopes,
    }


def detail(conn, project_id, asset_id):
    repo.scope(conn, project_id)
    require_assets(conn, project_id, [asset_id])
    item = view(
        conn.execute(base(project_id).where(A.c.id == asset_id)).mappings().one()
    )
    observation_rows = list(
        conn.execute(
            select(OBS)
            .where(OBS.c.project_id == project_id, OBS.c.asset_id == asset_id)
            .order_by(OBS.c.pk_id.desc())
            .limit(21)
        ).mappings()
    )
    item["observations"] = [repo.public_row(row) for row in observation_rows[:20]]
    item["observations_truncated"] = len(observation_rows) > 20
    item["relations"] = [
        dict(row)
        for row in conn.execute(
            select(R.c.id, R.c.src_asset_id, R.c.dst_asset_id, R.c.kind, R.c.basis)
            .where(
                R.c.project_id == project_id,
                or_(R.c.src_asset_id == asset_id, R.c.dst_asset_id == asset_id),
            )
            .order_by(R.c.pk_id)
            .limit(50)
        ).mappings()
    ]
    for name, table, fields in (
        ("steps", t.investigation_intent_assets, ("intent_id", "role")),
        ("facts", t.investigation_fact_assets, ("fact_id",)),
        ("findings", t.investigation_finding_assets, ("finding_id",)),
    ):
        rows = list(
            conn.execute(
                select(*(table.c[field] for field in fields))
                .where(table.c.project_id == project_id, table.c.asset_id == asset_id)
                .order_by(table.c.pk_id)
                .limit(51)
            ).mappings()
        )
        item[name] = [dict(row) for row in rows[:50]]
        item[name + "_truncated"] = len(rows) > 50
    item["asset_revision"] = revision(conn, project_id)
    return item


def observations(conn, project_id, asset_id, *, cursor=0, limit=20, observation_id=None):
    repo.scope(conn, project_id)
    require_assets(conn, project_id, [asset_id])
    rows = list(
        conn.execute(
            select(OBS)
            .where(
                OBS.c.project_id == project_id,
                OBS.c.asset_id == asset_id,
                OBS.c.pk_id > cursor,
                *([OBS.c.id == observation_id] if observation_id else []),
            )
            .order_by(OBS.c.pk_id)
            .limit(limit + 1)
        ).mappings()
    )
    return {
        "items": [repo.public_row(row) for row in rows[:limit]],
        "next_cursor": rows[limit - 1]["pk_id"] if len(rows) > limit else None,
    }


def graph(conn, project_id, *, center=None, depth=1, limit=200):
    repo.scope(conn, project_id)
    limit = max(1, min(limit, 500))
    depth = max(1, min(depth, 3))
    total = conn.execute(
        select(func.count()).select_from(M).where(M.c.project_id == project_id)
    ).scalar_one()
    if center:
        require_assets(conn, project_id, [center])
        selected = {center}
        frontier = {center}
        truncated = False
        for _ in range(depth):
            adjacent = list(
                conn.execute(
                    select(R.c.src_asset_id, R.c.dst_asset_id)
                    .where(
                        R.c.project_id == project_id,
                        or_(
                            R.c.src_asset_id.in_(frontier),
                            R.c.dst_asset_id.in_(frontier),
                        ),
                    )
                    .order_by(R.c.pk_id)
                    .limit(1001)
                )
            )
            truncated |= len(adjacent) > 1000
            frontier = {value for row in adjacent[:1000] for value in row} - selected
            room = limit - len(selected)
            truncated |= len(frontier) > room
            frontier = set(sorted(frontier)[:room])
            selected |= frontier
            if not frontier:
                break
        node_rows = list(
            conn.execute(
                base(project_id).where(A.c.id.in_(selected)).order_by(M.c.pk_id)
            ).mappings()
        )
    else:
        node_rows = list(
            conn.execute(base(project_id).order_by(M.c.pk_id).limit(limit)).mappings()
        )
        selected = {row["id"] for row in node_rows}
        truncated = total > len(node_rows)
    edges = (
        list(
            conn.execute(
                select(R.c.id, R.c.src_asset_id, R.c.dst_asset_id, R.c.kind, R.c.basis)
                .where(
                    R.c.project_id == project_id,
                    R.c.src_asset_id.in_(selected),
                    R.c.dst_asset_id.in_(selected),
                )
                .order_by(R.c.pk_id)
                .limit(1001)
            ).mappings()
        )
        if selected
        else []
    )
    return {
        "project_id": project_id,
        "asset_revision": revision(conn, project_id),
        "nodes": [view(row) for row in node_rows],
        "edges": [dict(row) for row in edges[:1000]],
        "total_nodes": total,
        "truncated": truncated or len(edges) > 1000,
        "depth": depth,
        "center": center,
    }


