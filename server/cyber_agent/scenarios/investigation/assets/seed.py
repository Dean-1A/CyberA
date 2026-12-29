"""Bounded shared-asset seeding and DNS linkage for DAST initialization."""

import os
import socket
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import insert, select, update

from cyber_agent.core.projects.models import ProjectStatus
from cyber_agent.core.projects.repository import set_status
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import namespace as bucket_namespace
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import scope as asset_scope
from cyber_agent.scenarios.investigation.assets import service as asset_service
from cyber_agent.scenarios.investigation.assets.identity import Identity, host_name

_SEED_EDGE_KINDS = ("EXPOSES", "HAS_ORIGIN", "HAS_ENDPOINT", "RESOLVES_TO")
_SEED_ROUND_LIMIT = 400
_SEED_TOTAL_LIMIT = 400
_DNS_PROBE_PREFIX = "dns_probe "
_DNS_BATCH = 3


def resolve_host(host, timeout=3.0):
    """Deterministic server-side DNS lookup with a hard timeout.

    Returns at most two distinct addresses; an empty list means "no answer"
    (recorded so the host is never retried). Runs OUTSIDE DB transactions.
    """
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(socket.getaddrinfo, host, None)
            infos = future.result(timeout=timeout)
    except Exception:
        return []
    seen = []
    for info in infos or []:
        address = info[4][0]
        if address not in seen:
            seen.append(address)
        if len(seen) == 2:
            break
    return seen


def seed_once(scenario, project):
    with scenario.database.transaction() as conn:
        current, _ = repo.scope(conn, project.id, lock=True)
        if current.status is not ProjectStatus.INITIALIZING:
            return
        entry = (
            conn.execute(
                select(t.investigation_dast_entries).where(
                    t.investigation_dast_entries.c.project_id == project.id
                )
            )
            .mappings()
            .one_or_none()
        )
        if entry is None or entry["seeded_at"] is not None:
            set_status(conn, project.id, ProjectStatus.ACTIVE)
            return
        count, truncated = seed_from_shared_bucket(conn, project.id, entry)
        conn.execute(
            update(t.investigation_dast_entries)
            .where(t.investigation_dast_entries.c.project_id == project.id)
            .values(seeded_at=utc_now())
        )
        set_status(conn, project.id, ProjectStatus.ACTIVE)
        if count:
            # No asset_ids: imported surface must not count as tested (D3).
            repo.create_fact(
                conn,
                project.id,
                {
                    "claim": f"情报导入：共享桶中入口 host 子树共 {count} 项资产已进入本项目视野"
                    + ("（超出上限已截断）" if truncated else ""),
                    "evidence": "导入资产 role=imported，覆盖视图单列为情报底座；"
                    "它们是起点线索，不构成复测义务，也不代表已验证。",
                },
            )


def _unprobed_domains(conn, project_id):
    """Member domains with neither a RESOLVES_TO edge nor a DNS probe marker."""
    return list(
        conn.execute(
            select(
                t.investigation_assets.c.id,
                t.investigation_assets.c.identity_json,
            )
            .join(
                t.investigation_project_assets,
                t.investigation_project_assets.c.asset_id
                == t.investigation_assets.c.id,
            )
            .where(
                t.investigation_project_assets.c.project_id == project_id,
                t.investigation_assets.c.kind == "domain",
                ~select(t.investigation_asset_relations.c.pk_id)
                .where(
                    t.investigation_asset_relations.c.project_id == project_id,
                    t.investigation_asset_relations.c.src_asset_id
                    == t.investigation_assets.c.id,
                    t.investigation_asset_relations.c.kind == "RESOLVES_TO",
                )
                .exists(),
                ~select(t.investigation_asset_observations.c.pk_id)
                .where(
                    t.investigation_asset_observations.c.project_id == project_id,
                    t.investigation_asset_observations.c.asset_id
                    == t.investigation_assets.c.id,
                    t.investigation_asset_observations.c.summary.like(
                        _DNS_PROBE_PREFIX + "%"
                    ),
                )
                .exists(),
            )
            .limit(_DNS_BATCH)
        ).mappings()
    )


def _link_resolved(conn, project_id, domain_id, host, addresses):
    """Derived IP members and RESOLVES_TO edges for one probed domain."""
    realm = asset_service.asset_realm(conn, project_id)
    declarations = asset_scope.load_declarations(conn, project_id)
    host_state = asset_scope.judge_host("domain", host, declarations)
    now = utc_now()
    for address in addresses:
        identity = Identity("ip", {"host": address}, address)
        ip_id = asset_service.identity_id(conn, realm, identity)
        existing = conn.execute(
            select(t.investigation_project_assets.c.pk_id).where(
                t.investigation_project_assets.c.project_id == project_id,
                t.investigation_project_assets.c.asset_id == ip_id,
            )
        ).first()
        if not existing:
            conn.execute(
                insert(t.investigation_project_assets).values(
                    project_id=project_id,
                    asset_id=ip_id,
                    host_asset_id=ip_id,
                    root_asset_id=None,
                    domain_level=None,
                    role="derived",
                    scope_status=asset_scope.judge_host("ip", address, declarations)
                    if asset_scope.judge_host("ip", address, declarations) == "in_scope"
                    else host_state,
                    first_seen_at=now,
                    last_seen_at=now,
                )
            )
        asset_service.ensure_link(
            conn,
            t.investigation_asset_relations,
            id=asset_service.new_id("ar"),
            project_id=project_id,
            src_asset_id=domain_id,
            dst_asset_id=ip_id,
            kind="RESOLVES_TO",
            basis="dns_probe",
        )


def auto_dns_links(scenario, project):
    """Resolve member domains server-side, once per host per project.

    Connectivity no longer depends on the model remembering resolved_ip.
    All network I/O happens OUTSIDE any DB transaction (trusted init
    segment); writes are idempotent via the dns_probe observation marker.
    """
    if os.getenv("CYBER_AGENT_DAST_AUTO_DNS", "true").strip().lower() in {
        "0",
        "false",
        "no",
    }:
        return
    with scenario.database.connection() as conn:
        pending = _unprobed_domains(conn, project.id)
    for row in pending:
        host = (row["identity_json"] or {}).get("host", "")
        addresses = resolve_host(host)
        with scenario.database.transaction() as conn:
            current, _ = repo.scope(conn, project.id, lock=True)
            if current.status is not ProjectStatus.ACTIVE:
                return
            probed = conn.execute(
                select(t.investigation_asset_observations.c.pk_id).where(
                    t.investigation_asset_observations.c.project_id == project.id,
                    t.investigation_asset_observations.c.asset_id == row["id"],
                    t.investigation_asset_observations.c.summary.like(
                        _DNS_PROBE_PREFIX + "%"
                    ),
                )
            ).first()
            if probed:
                continue
            summary = _DNS_PROBE_PREFIX + (
                "resolved " + ", ".join(addresses) if addresses else "no answer"
            )
            conn.execute(
                insert(t.investigation_asset_observations).values(
                    id=asset_service.new_id("o"),
                    project_id=project.id,
                    asset_id=row["id"],
                    run_id="system:dns",
                    attempt=0,
                    intent_id="system:dns",
                    summary=summary,
                    source_kind="dns_probe",
                    attributes_json={
                        "source_kind": "dns_probe",
                        "addresses": addresses,
                    },
                    created_at=utc_now(),
                )
            )
            if not addresses:
                continue
            _link_resolved(conn, project.id, row["id"], host, addresses)
            asset_service.changed(conn, project.id)


def _peer_subtree(conn, peers, host_row, kind):
    """Asset ids and edges reachable from the entry host in peer projects."""
    # Bounded BFS over EXPOSES/HAS_ORIGIN/HAS_ENDPOINT/RESOLVES_TO edges,
    # unioned across peer projects; edges always go container -> member.
    selected = {host_row}
    edges = {}
    truncated = False
    frontier = {host_row}
    if kind == "ip":
        # IP entry: follow RESOLVES_TO backwards first so the naming
        # domains (and their subtrees) join the import too.
        reverse = list(
            conn.execute(
                select(
                    t.investigation_asset_relations.c.src_asset_id,
                    t.investigation_asset_relations.c.dst_asset_id,
                    t.investigation_asset_relations.c.kind,
                ).where(
                    t.investigation_asset_relations.c.project_id.in_(peers),
                    t.investigation_asset_relations.c.kind == "RESOLVES_TO",
                    t.investigation_asset_relations.c.dst_asset_id == host_row,
                )
            )
        )
        for src, dst, edge_kind in reverse:
            edges[(src, dst, edge_kind)] = True
            if src not in selected:
                selected.add(src)
                frontier.add(src)
    for _ in range(4):
        if not frontier:
            break
        rows = list(
            conn.execute(
                select(
                    t.investigation_asset_relations.c.src_asset_id,
                    t.investigation_asset_relations.c.dst_asset_id,
                    t.investigation_asset_relations.c.kind,
                )
                .where(
                    t.investigation_asset_relations.c.project_id.in_(peers),
                    t.investigation_asset_relations.c.kind.in_(_SEED_EDGE_KINDS),
                    t.investigation_asset_relations.c.src_asset_id.in_(frontier),
                )
                .limit(_SEED_ROUND_LIMIT + 1)
            )
        )
        truncated |= len(rows) > _SEED_ROUND_LIMIT
        frontier = set()
        for src, dst, edge_kind in rows[:_SEED_ROUND_LIMIT]:
            edges[(src, dst, edge_kind)] = True
            if dst not in selected:
                selected.add(dst)
                frontier.add(dst)
        room = _SEED_TOTAL_LIMIT - len(selected)
        if room <= 0:
            truncated |= bool(frontier)
            frontier = set(sorted(frontier)[: max(room, 0)])
            selected |= frontier
            break
    return selected, edges, truncated


def _scope_judge(conn, project_id, ids, host_row, parents):
    """Prefetched subtree and its scope judgment against this project's declarations."""
    declarations = asset_scope.load_declarations(conn, project_id)
    # One prefetch: id -> (kind, host value) for the whole subtree, so the
    # RESOLVES_TO closure walk (design §4.10) needs no per-asset queries.
    subtree = {
        row["id"]: (row["kind"], row["identity_json"] or {})
        for row in conn.execute(
            select(
                t.investigation_assets.c.id,
                t.investigation_assets.c.kind,
                t.investigation_assets.c.identity_json,
            ).where(t.investigation_assets.c.id.in_(ids))
        ).mappings()
    }

    def host_value_of(asset_id):
        kind, identity = subtree[asset_id]
        return kind, identity.get("host") or (identity.get("origin") or {}).get(
            "host", ""
        )

    def judge(asset_id):
        kind, host_value = host_value_of(asset_id)
        if kind not in {"domain", "ip"}:
            host_kind, host_addr = (
                host_value_of(host_row) if host_row in subtree else ("domain", "")
            )
            return asset_scope.judge_host(host_kind, host_addr, declarations)
        state = asset_scope.judge_host(kind, host_value, declarations)
        if state == "in_scope" or kind != "ip":
            return state
        # RESOLVES_TO closure: an IP an in_scope domain resolves to is
        # in_scope even without a declared CIDR (§4.10).
        ancestor = parents.get(asset_id)
        for _ in range(4):
            if ancestor not in subtree:
                break
            anc_kind, anc_host = host_value_of(ancestor)
            if anc_kind == "domain":
                if (
                    asset_scope.judge_host("domain", anc_host, declarations)
                    == "in_scope"
                ):
                    return "in_scope"
                break
            ancestor = parents.get(ancestor)
        return state

    return subtree, judge


def _record_import(conn, project_id, asset_id, peers, truncated, now):
    """Observation naming the peer projects an imported asset came from."""
    source_projects = sorted(
        conn.execute(
            select(t.investigation_project_assets.c.project_id).where(
                t.investigation_project_assets.c.asset_id == asset_id,
                t.investigation_project_assets.c.project_id.in_(peers),
            )
        )
        .scalars()
        .unique()
    )[:8]
    conn.execute(
        insert(t.investigation_asset_observations).values(
            id=asset_service.new_id("o"),
            project_id=project_id,
            asset_id=asset_id,
            run_id="system:import",
            attempt=0,
            intent_id="system:import",
            summary=(
                "情报导入：来自 "
                + ", ".join(source_projects)
                + " 的共享资产（entry host 子树）"
            ),
            source_kind="project_import",
            attributes_json={
                "source_kind": "project_import",
                "source_projects": source_projects,
                "truncated": truncated,
            },
            created_at=now,
        )
    )


def seed_from_shared_bucket(conn, project_id, entry):
    kind, host = host_name(entry["entry_host"])
    realm = conn.execute(
        select(t.investigation_projects.c.asset_realm).where(
            t.investigation_projects.c.project_id == project_id
        )
    ).scalar_one()
    host_digest = Identity(kind, {"host": host}, host).digest
    host_row = (
        conn.execute(
            select(t.investigation_assets.c.id).where(
                t.investigation_assets.c.namespace == bucket_namespace(conn),
                t.investigation_assets.c.realm_id == realm,
                t.investigation_assets.c.kind == kind,
                t.investigation_assets.c.identity_version == 1,
                t.investigation_assets.c.identity_digest == host_digest,
            )
        )
        .scalars()
        .first()
    )
    if not host_row:
        return 0, False
    peers = select(t.investigation_projects.c.project_id).where(
        t.investigation_projects.c.asset_realm == realm,
        t.investigation_projects.c.project_id != project_id,
    )
    if not conn.execute(peers.limit(1)).first():
        return 0, False
    selected, edges, truncated = _peer_subtree(conn, peers, host_row, kind)
    # Unprobed static material registrations stay local to the project that
    # uploaded the archive until at least one peer has non-material membership.
    if selected:
        live_peer_members = set(
            conn.execute(
                select(t.investigation_project_assets.c.asset_id).where(
                    t.investigation_project_assets.c.project_id.in_(peers),
                    t.investigation_project_assets.c.asset_id.in_(selected),
                    t.investigation_project_assets.c.role != "material",
                )
            ).scalars()
        )
        selected &= live_peer_members
        edges = {
            edge: True
            for edge in edges
            if edge[0] in selected and edge[1] in selected
        }
    # The entry host itself is part of the imported surface: without its
    # membership, imported members would reference a host the project does
    # not know and the coverage host grouping would fragment.
    if not selected and not edges:
        return 0, False
    # Pin shared identity rows against a concurrent project delete (H1).
    conn.execute(
        select(t.investigation_assets.c.id)
        .where(t.investigation_assets.c.id.in_(selected | {host_row}))
        .with_for_update()
    )
    parents = {}
    for src, dst, _kind in edges:
        parents.setdefault(dst, src)
    subtree, judge = _scope_judge(
        conn, project_id, selected | {host_row}, host_row, parents
    )
    now = utc_now()
    for asset_id in sorted(selected):
        existing = conn.execute(
            select(t.investigation_project_assets.c.pk_id).where(
                t.investigation_project_assets.c.project_id == project_id,
                t.investigation_project_assets.c.asset_id == asset_id,
            )
        ).first()
        if existing:
            continue
        kind, _ = subtree[asset_id]
        # Imported surface is re-judged against THIS project's declarations
        # (design §4.10): the same asset may be in_scope for one project
        # and unknown for another.
        state = judge(asset_id)
        parent = parents.get(asset_id)
        host_of = (
            asset_id
            if kind in {"domain", "ip"}
            else (parent if parent in selected | {host_row} else host_row)
        )
        conn.execute(
            insert(t.investigation_project_assets).values(
                project_id=project_id,
                asset_id=asset_id,
                host_asset_id=host_of,
                root_asset_id=None,
                domain_level=None,
                role="imported",
                scope_status=state,
                first_seen_at=now,
                last_seen_at=now,
            )
        )
        _record_import(conn, project_id, asset_id, peers, truncated, now)
    for src, dst, edge_kind in sorted(edges):
        asset_service.ensure_link(
            conn,
            t.investigation_asset_relations,
            id=asset_service.new_id("ar"),
            project_id=project_id,
            src_asset_id=src,
            dst_asset_id=dst,
            kind=edge_kind,
            basis="project_import",
        )
    if selected:
        asset_service.changed(conn, project_id)
    return len(selected), truncated
