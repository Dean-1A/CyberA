"""Decide's coverage view: which in-scope assets are tested, excluded or still
open, ordered for the next Steps, with peer evidence and unseen bucket items."""

from sqlalchemy import func, select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import risk_coverage
from cyber_agent.scenarios.investigation.assets.coverage import excluded_assets
from cyber_agent.scenarios.investigation.assets.intel import _peer_ids
from cyber_agent.scenarios.investigation.assets.queries import (
    OBS,
    A,
    M,
    _coverage_facts,
    base,
    tested_assets,
)
from cyber_agent.scenarios.investigation.assets.service import revision

_KIND_WEIGHT = {
    "endpoint": 0,
    "web_origin": 1,
    "service": 2,
    "domain": 3,
    "ip": 4,
}


def _untested_order(item):
    # This project's fresh discoveries first (material surfaces awaiting their
    # first live probe lead within the same kind), then kind depth, then recency.
    return (
        item["role"] == "imported",
        _KIND_WEIGHT.get(item["kind"], 9),
        item["role"] != "material",
        -item["cursor"],
    )


def coverage_view(
    rows,
    tested,
    findings,
    observations,
    *,
    host_limit=20,
    top_limit=12,
    per_host=5,
    peer_tested=None,
):
    """Pure assembler: host-grouped tested/untested aggregates for the Decide view.

    tested carries asset ids anchored by this project's Facts (design §5);
    findings/observations map asset id -> count. peer_tested (soft
    inheritance, user decision) maps asset id -> {"latest_at", "projects"}:
    presented for the agent's own freshness judgment, never counted toward
    tested and never changing the sort order.
    """
    peer_tested = peer_tested or {}
    items = [
        {
            "id": row["id"],
            "kind": row["kind"],
            "label": (row["label"] or "")[:120],
            "scope_status": row["scope_status"],
            "role": row["role"],
            "tested": row["id"] in tested,
            "peer_tested_at": (peer_tested.get(row["id"]) or {}).get("latest_at"),
            "peer_tested_by": sorted(
                (peer_tested.get(row["id"]) or {}).get("projects", [])
            )[:4],
            "findings": findings.get(row["id"], 0),
            "observations": observations.get(row["id"], 0),
            "cursor": row["cursor"],
            "host_asset_id": row["host_asset_id"],
        }
        for row in rows
    ]
    by_id = {item["id"]: item for item in items}
    # Scope-aware denominator (design §4.10/D8): the denominator is in_scope
    # only. unknown stays visible as pivot candidates counted apart, and
    # out_of_scope leaves coverage entirely.
    covered = [item for item in items if item["scope_status"] == "in_scope"]
    unknown_total = sum(
        1 for item in items if item["scope_status"] == "unknown"
    )
    out_total = len(items) - len(covered) - unknown_total
    groups = {}
    for item in covered:
        host_id = item["host_asset_id"]
        if not host_id:
            host_id = item["id"] if item["kind"] in {"domain", "ip"} else None
        host = by_id.get(host_id) if host_id else None
        if host is not None and host is not item:
            bucket = groups.setdefault(
                host_id,
                {
                    "host_id": host_id,
                    "host_label": host["label"],
                    "host_kind": host["kind"],
                    "items": [],
                },
            )
            bucket["items"].append(item)
        else:
            # Hosts themselves and unhosted identities live in their own group.
            bucket = groups.setdefault(
                item["id"],
                {
                    "host_id": item["id"],
                    "host_label": item["label"],
                    "host_kind": item["kind"],
                    "items": [],
                },
            )
            if host is item:
                bucket["items"].append(item)
    rendered = []
    for bucket in groups.values():
        members = bucket["items"]
        untested = [m for m in members if not m["tested"]]
        untested.sort(key=_untested_order)
        rendered.append(
            {
                "host_id": bucket["host_id"],
                "host_label": bucket["host_label"],
                "host_kind": bucket["host_kind"],
                "total": len(members),
                "tested": len(members) - len(untested),
                "findings": sum(m["findings"] for m in members),
                "observations": sum(m["observations"] for m in members),
                "untested_by_kind": {
                    kind: sum(1 for m in untested if m["kind"] == kind)
                    for kind in sorted({m["kind"] for m in untested})
                },
                "untested_sample": [
                    {k: m[k] for k in ("id", "kind", "label", "role", "findings")}
                    for m in untested[:per_host]
                ],
            }
        )
    rendered.sort(key=lambda g: (-(g["total"] - g["tested"]), -g["total"]))
    truncated = len(rendered) > host_limit
    unknown_untested = [
        item
        for item in items
        if not item["tested"] and item["scope_status"] == "unknown"
    ]
    all_untested = [item for item in covered if not item["tested"]]
    all_untested.sort(key=_untested_order)
    unknown_untested.sort(key=_untested_order)
    untested_by_kind = {}
    for item in all_untested:
        untested_by_kind[item["kind"]] = untested_by_kind.get(item["kind"], 0) + 1
    return {
        "total": len(covered),
        "tested": sum(1 for item in covered if item["tested"]),
        "material_unprobed_total": sum(
            1 for item in covered if item["role"] == "material" and not item["tested"]
        ),
        "imported_total": sum(1 for item in covered if item["role"] == "imported"),
        "unknown_total": unknown_total,
        "out_of_scope_total": out_total,
        # Soft inheritance: how much of the untested backlog other projects
        # already anchored Facts on — data for the agent's own judgment.
        "peer_tested_total": sum(
            1
            for item in covered
            if not item["tested"] and item["peer_tested_at"] is not None
        ),
        "untested_by_kind": untested_by_kind,
        "untested_top": [
            {
                k: item[k]
                for k in (
                    "id",
                    "kind",
                    "label",
                    "host_asset_id",
                    "role",
                    "findings",
                    "peer_tested_at",
                    "peer_tested_by",
                )
            }
            for item in (all_untested + unknown_untested)[:top_limit]
        ],
        "hosts": rendered[:host_limit],
        "hosts_truncated": truncated,
        # Imported assets are a head start, not a retest obligation (design D3);
        # unknown are pivot candidates pending authorization review (§4.10).
        "note": (
            "tested=本项目验证 Fact 或有探测依据的排除台账；排除不代表所有风险已验证；"
            "role=material 表示来自补充材料逆向登记、尚无线上实测观察（须先实测探测后才能验证或排除）；"
            "imported 为情报底座，不构成复测义务；"
            "unknown=授权未明的 pivot 候选，单独确认后再测；"
            "bucket_unseen=共享桶内他项目已见、本项目未见（覆盖充分仅对已见面成立）；"
            "peer_tested=他项目 fact 锚定的时间与来源，按新鲜度自行判断是否复验"
        ),
    }


def coverage(conn, project_id, *, host_limit=20, top_limit=12, risk=False):
    repo.scope(conn, project_id)
    rows = list(
        conn.execute(base(project_id).order_by(M.c.pk_id)).mappings()
    )
    tested = set(conn.execute(tested_assets(project_id)).scalars())
    findings = {
        row[0]: row[1]
        for row in conn.execute(
            select(
                t.investigation_finding_assets.c.asset_id,
                func.count(),
            )
            .where(t.investigation_finding_assets.c.project_id == project_id)
            .group_by(t.investigation_finding_assets.c.asset_id)
        )
    }
    observations = {
        row[0]: row[1]
        for row in conn.execute(
            select(OBS.c.asset_id, func.count())
            .where(OBS.c.project_id == project_id)
            .group_by(OBS.c.asset_id)
        )
    }
    view = coverage_view(
        rows,
        tested,
        findings,
        observations,
        host_limit=host_limit,
        top_limit=top_limit,
        peer_tested=_peer_tested(conn, project_id),
    )
    view["project_id"] = project_id
    view["asset_revision"] = revision(conn, project_id)
    view.update(_bucket_unseen(conn, project_id, rows))
    excluded = excluded_assets(project_id).subquery()
    view["excluded_total"] = conn.execute(
        select(func.count(func.distinct(M.c.asset_id))).where(
            M.c.project_id == project_id, M.c.scope_status == "in_scope",
            M.c.asset_id.in_(select(excluded.c.asset_id)),
        )
    ).scalar_one()
    if risk:
        entries = risk_coverage.current(conn, project_id)
        gap_items = [
            {
                "asset_id": entry["asset_id"],
                "risk_area": entry["risk_area"],
                "outcome": entry["outcome"],
                "gap": risk_coverage.entry_gap(entry),
            }
            for entry in entries
            if risk_coverage.entry_gap(entry)
        ]
        view["risk_coverage"] = {
            **risk_coverage.counts(conn, project_id, entries=entries),
            "gap_items": gap_items[:20],
        }
    return view


def _peer_tested(conn, project_id):
    """Soft tested-inheritance data (user decision): who else anchored a Fact
    on each shared asset and when. Presented for the agent's own judgment —
    it never counts toward this project's tested (design D3 unchanged).
    """
    realm = conn.execute(
        select(t.investigation_projects.c.asset_realm).where(
            t.investigation_projects.c.project_id == project_id
        )
    ).scalar_one()
    if not realm:
        return {}
    peers = _peer_ids(conn, project_id, realm)
    anchors = _coverage_facts()
    rows = conn.execute(
        select(anchors.c.asset_id, anchors.c.project_id, anchors.c.created_at)
        .where(anchors.c.project_id.in_(peers))
        .order_by(anchors.c.created_at.desc())
        .limit(2000)
    ).mappings()
    result = {}
    for row in rows:
        entry = result.setdefault(
            row["asset_id"], {"latest_at": None, "projects": set()}
        )
        entry["projects"].add(row["project_id"])
        if entry["latest_at"] is None:
            entry["latest_at"] = row["created_at"]
    return result


def _bucket_unseen(conn, project_id, rows):
    """Cross-project denominator share from the shared asset discovery bucket
    (prior agent discovery reused across projects in the same asset realm).

    Two match scopes: assets under this project's own hosts, plus assets on
    sibling hosts that fall inside the DECLARED authorization suffixes/CIDRs
    (a peer's api.target.test counts even before this project ever saw that
    host). Zero for non-shared-realm projects.
    """
    import ipaddress as _ip

    realm = conn.execute(
        select(t.investigation_projects.c.asset_realm).where(
            t.investigation_projects.c.project_id == project_id
        )
    ).scalar_one()
    if not realm:
        return {"bucket_unseen_total": 0, "bucket_unseen_by_kind": {}}
    my_hosts = {
        row["host_asset_id"] or row["id"]
        for row in rows
        if row["kind"] in {"domain", "ip"}
    }
    my_assets = {row["id"] for row in rows}
    if not my_hosts and not my_assets:
        return {"bucket_unseen_total": 0, "bucket_unseen_by_kind": {}}
    from cyber_agent.scenarios.investigation.assets import scope as asset_scope

    declarations = asset_scope.load_declarations(conn, project_id)
    bucket_projects = select(t.investigation_projects.c.project_id).where(
        t.investigation_projects.c.asset_realm == realm
    )

    candidates = list(
        conn.execute(
            select(
                func.coalesce(M.c.host_asset_id, M.c.asset_id).label("host_id"),
                A.c.id,
                A.c.kind,
                A.c.label.label("asset_label"),
            )
            .join(A, A.c.id == M.c.asset_id)
            .where(
                M.c.project_id.in_(bucket_projects),
                M.c.role != "material",
                A.c.id.notin_(my_assets),
            )
            .distinct()
            .limit(2000)
        ).mappings()
    )

    def host_matches_declarations(host_label):
        host = (host_label or "").strip().lower().rstrip(".")
        if not host:
            return False
        suffixes = declarations["suffixes"] + [
            suffix
            for suffix in [declarations.get("entry_host")]
            if suffix
        ]
        if any(host == suffix or host.endswith("." + suffix) for suffix in suffixes):
            return True
        try:
            address = _ip.ip_address(host)
        except ValueError:
            return False
        return any(
            address in _ip.ip_network(cidr, strict=False)
            for cidr in declarations["cidrs"]
        )

    # Phase 1: sibling HOST identities inside the declared authorization
    # (their labels are hostnames); Phase 2 admits their subtree members too.
    sibling_hosts = {
        row["id"]
        for row in candidates
        if row["kind"] in {"domain", "ip"}
        and host_matches_declarations(row["asset_label"])
    }
    unseen = [
        row
        for row in candidates
        if row["host_id"] in my_hosts or row["host_id"] in sibling_hosts
    ][:500]
    by_kind = {}
    for row in unseen:
        by_kind[row["kind"]] = by_kind.get(row["kind"], 0) + 1
    return {
        "bucket_unseen_total": sum(by_kind.values()),
        "bucket_unseen_by_kind": by_kind,
        "bucket_unseen_sample": [
            {
                "asset_id": row["id"],
                "kind": row["kind"],
                "label": (row["asset_label"] or "")[:120],
            }
            for row in unseen[:8]
        ],
    }
