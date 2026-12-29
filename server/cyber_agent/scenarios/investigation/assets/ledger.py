"""Read-only global asset ledger over namespace-scoped project memberships."""

from collections import defaultdict

from sqlalchemy import and_, func, or_, select, text

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.scope import namespace
from cyber_agent.scenarios.investigation.assets.identity import host_name


def asset_ledger(database):
    assets = t.investigation_assets
    members = t.investigation_project_assets
    links = t.investigation_fact_assets
    fact_table = t.investigation_facts
    hosts = assets.alias("host_asset")
    with database.connection() as conn:
        current_namespace = namespace(conn)
        # Demo memberships can lack a parent, but foreign projects cannot leak.
        visible_projects = or_(
            t.projects.c.id.is_(None),
            t.projects.c.namespace == current_namespace,
        )
        rows = (
            conn.execute(
                select(
                    assets.c.id,
                    assets.c.kind,
                    assets.c.label,
                    assets.c.identity_json,
                    assets.c.realm_id,
                    members.c.project_id,
                    members.c.scope_status,
                    members.c.first_seen_at,
                    members.c.last_seen_at,
                    t.projects.c.title.label("project_title"),
                    t.projects.c.project_type,
                    hosts.c.kind.label("host_kind"),
                    hosts.c.identity_json.label("host_identity"),
                )
                .select_from(assets)
                .join(members, members.c.asset_id == assets.c.id)
                .outerjoin(t.projects, t.projects.c.id == members.c.project_id)
                .outerjoin(
                    hosts,
                    and_(
                        hosts.c.id == members.c.host_asset_id,
                        hosts.c.namespace == current_namespace,
                        hosts.c.realm_id == assets.c.realm_id,
                        hosts.c.kind.in_(("domain", "ip")),
                    ),
                )
                .where(
                    assets.c.namespace == current_namespace,
                    visible_projects,
                )
                .order_by(assets.c.kind, assets.c.label)
            )
            .mappings()
            .all()
        )
        tested_rows = conn.execute(
            select(
                links.c.project_id,
                links.c.asset_id,
                func.count(func.distinct(links.c.fact_id)),
            )
            .select_from(links)
            .join(
                fact_table,
                and_(
                    fact_table.c.project_id == links.c.project_id,
                    fact_table.c.id == links.c.fact_id,
                ),
            )
            .join(assets, assets.c.id == links.c.asset_id)
            .outerjoin(t.projects, t.projects.c.id == links.c.project_id)
            .where(
                assets.c.namespace == current_namespace,
                visible_projects,
                fact_table.c.withdrawn_at.is_(None),
            )
            .group_by(links.c.project_id, links.c.asset_id)
        ).all()
        relation_rows = _global_relations(conn, current_namespace)
    tested = {
        (project_id, asset_id): facts for project_id, asset_id, facts in tested_rows
    }
    merged: dict[str, dict] = {}
    referenced_hosts: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        asset_id = row["id"]
        item = merged.setdefault(
            asset_id,
            {
                "id": asset_id,
                "kind": row["kind"],
                "label": row["label"],
                "identity": row["identity_json"],
                "realm_id": row["realm_id"],
                "host": _identity_host(row["kind"], row["identity_json"]),
                "first_seen_at": row["first_seen_at"],
                "last_seen_at": row["last_seen_at"],
                "projects": [],
                "tested_projects": 0,
            },
        )
        item["first_seen_at"] = min(item["first_seen_at"], row["first_seen_at"])
        item["last_seen_at"] = max(item["last_seen_at"], row["last_seen_at"])
        if item["host"] is None:
            host = _identity_host(row["host_kind"], row["host_identity"])
            if host is not None:
                referenced_hosts[asset_id].add(host)
        facts = tested.get((row["project_id"], asset_id), 0)
        item["projects"].append(
            {
                "project_id": row["project_id"],
                "project_title": row["project_title"],
                "project_type": row["project_type"],
                "scope_status": row["scope_status"],
                "tested": facts > 0,
                "facts": facts,
            }
        )
        if facts > 0:
            item["tested_projects"] += 1
    for asset_id, candidates in referenced_hosts.items():
        if len(candidates) == 1:
            merged[asset_id]["host"] = next(iter(candidates))
    items = sorted(
        merged.values(),
        key=lambda item: (-len(item["projects"]), item["kind"], item["label"]),
    )
    return {
        "total": len(items),
        "by_kind": _counts(items),
        "tested_any": sum(1 for item in items if item["tested_projects"] > 0),
        "items": items,
        "relations": relation_rows,
    }


def _global_relations(conn, current_namespace, limit=5000):
    """Identity edges deduped across projects (same pair recorded by several
    projects collapses to one edge). Relations never prove reachability."""
    assets = t.investigation_assets
    edges = conn.execute(
        select(
            t.investigation_asset_relations.c.src_asset_id,
            t.investigation_asset_relations.c.dst_asset_id,
            t.investigation_asset_relations.c.kind,
        )
        .join(assets, assets.c.id == t.investigation_asset_relations.c.src_asset_id)
        .join(
            assets.alias("dst_asset"),
            text("dst_asset.id = investigation_asset_relations.dst_asset_id"),
        )
        .where(
            assets.c.namespace == current_namespace,
            text("dst_asset.namespace = :ns"),
        ),
        {"ns": current_namespace},
    ).all()
    unique = {(src, dst, kind) for src, dst, kind in edges}
    return [
        {"src": src, "dst": dst, "kind": kind}
        for src, dst, kind in sorted(unique)[:limit]
    ]


def _identity_host(kind, identity):
    """Read a validated host field; labels and endpoint paths are never identities."""
    if not isinstance(identity, dict):
        return None
    if kind == "endpoint":
        identity = identity.get("origin")
    elif kind not in {"domain", "ip", "service", "web_origin"}:
        return None
    if not isinstance(identity, dict) or not isinstance(identity.get("host"), str):
        return None
    try:
        host_kind, host = host_name(identity["host"])
    except ValueError:
        return None
    if kind in {"domain", "ip"} and host_kind != kind:
        return None
    return host


def _counts(items):
    counts: dict[str, int] = {}
    for item in items:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    return counts
