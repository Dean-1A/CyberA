"""Scope tri-state determination for asset membership (design §4.10, M2c).

States:
- in_scope:      declared authorization — entry host subtree, declared domain
                 suffixes, declared CIDRs (ip kind only).
- out_of_scope:  explicit exclusion (user exclude suffix) — data stays, but
                 excluded from coverage denominator and intel broadcast.
- unknown:       everything else — pivot candidates; visible, counted apart.

Judgment is a pure function of declarations plus normalized identities; the
deny-list (hard write gate) lives in service.record_observations and fires
before any row is written, so it never reaches membership state.
"""

from __future__ import annotations

import ipaddress

from sqlalchemy import select, update
from sqlalchemy.dialects.mysql import insert

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now

IN_SCOPE = "in_scope"
OUT_OF_SCOPE = "out_of_scope"
UNKNOWN = "unknown"


def judge_host(host_kind, host, declarations):
    """Pure tri-state judgment for one host identity.

    declarations: dict(entry_host, suffixes, cidrs, excludes) — all normalized
    (lowercase domain / valid CIDR strings).
    """
    host = host.strip().lower()
    for exclude in declarations["excludes"]:
        if host == exclude or host.endswith("." + exclude):
            return OUT_OF_SCOPE
    entry = (declarations["entry_host"] or "").lower()
    if entry and host == entry:
        return IN_SCOPE
    for suffix in declarations["suffixes"]:
        if host == suffix or host.endswith("." + suffix):
            return IN_SCOPE
    if host_kind == "ip":
        address = ipaddress.ip_address(host)
        for cidr in declarations["cidrs"]:
            if address in ipaddress.ip_network(cidr, strict=False):
                return IN_SCOPE
    return UNKNOWN


def _normalize_suffix(value):
    value = (value or "").strip().lower().rstrip(".")
    return value or None


def _normalize_cidr(value):
    value = (value or "").strip()
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


def load_declarations(conn, project_id):
    rows = conn.execute(
        select(t.investigation_project_scopes.c.kind, t.investigation_project_scopes.c.value)
        .where(t.investigation_project_scopes.c.project_id == project_id)
        .order_by(t.investigation_project_scopes.c.pk_id)
    ).all()
    entry_host = conn.execute(
        select(t.investigation_dast_entries.c.entry_host).where(
            t.investigation_dast_entries.c.project_id == project_id
        )
    ).scalar_one_or_none()
    suffixes, cidrs, excludes = [], [], []
    for kind, value in rows:
        if kind == "domain_suffix":
            suffix = _normalize_suffix(value)
            if suffix:
                suffixes.append(suffix)
        elif kind == "cidr":
            network = _normalize_cidr(value)
            if network:
                cidrs.append(network)
        elif kind == "exclude":
            suffix = _normalize_suffix(value)
            if suffix:
                excludes.append(suffix)
    return {
        "entry_host": (entry_host or "").lower() or None,
        "suffixes": sorted(set(suffixes)),
        "cidrs": sorted(set(cidrs)),
        "excludes": sorted(set(excludes)),
    }


def record_declaration(conn, project_id, kind, value, source) -> bool:
    result = conn.execute(
        insert(t.investigation_project_scopes)
        .values(
            project_id=project_id,
            kind=kind,
            value=value,
            source=source,
            created_at=utc_now(),
        )
        .on_duplicate_key_update(pk_id=t.investigation_project_scopes.c.pk_id)
    )
    return bool(result.rowcount)


def apply_declarations(conn, project_id) -> int:
    """Re-judge existing memberships after new declarations (design §4.10).

    Upgrade-only, mirroring record_observations: unknown -> determined, never
    regress. Hosts judge directly; non-host members inherit their host's state
    (same semantics as judge_topology). Explicit overrides and out_of_scope
    rows are left untouched.
    """
    members = t.investigation_project_assets
    declarations = load_declarations(conn, project_id)
    rows = conn.execute(
        select(
            members.c.pk_id,
            members.c.asset_id,
            members.c.host_asset_id,
            members.c.scope_status,
            t.investigation_assets.c.kind,
            t.investigation_assets.c.identity_json,
        )
        .join(
            t.investigation_assets,
            t.investigation_assets.c.id == members.c.asset_id,
        )
        .where(members.c.project_id == project_id)
    ).mappings().all()
    host_state = {}
    for row in rows:
        if row["kind"] in {"domain", "ip"}:
            host = (row["identity_json"] or {}).get("host")
            if host:
                host_state[row["asset_id"]] = judge_host(
                    row["kind"], host, declarations
                )
    upgraded = 0
    for row in rows:
        if row["scope_status"] != UNKNOWN:
            continue
        state = host_state.get(row["asset_id"])
        if state is None:
            state = host_state.get(row["host_asset_id"])
        if state and state != UNKNOWN:
            conn.execute(
                update(members)
                .where(members.c.pk_id == row["pk_id"])
                .values(scope_status=state, last_seen_at=utc_now())
            )
            upgraded += 1
    return upgraded


def judge_topology(topology, declarations):
    """Judge every identity of one normalized observation.

    Hosts judge directly; non-host members inherit their host's state
    (containment derives from identity, and identity carries scope). An IP
    that a domain host resolves to (RESOLVES_TO, design §4.10) inherits that
    host's in_scope even without a declared CIDR.
    """
    host = topology.identities[topology.host_index]
    host_state = judge_host(host.kind, host.fields["host"], declarations)
    states = []
    for identity in topology.identities:
        if identity.kind == "domain":
            states.append(judge_host("domain", identity.fields["host"], declarations))
        elif identity.kind == "ip":
            own = judge_host("ip", identity.fields["host"], declarations)
            if own == IN_SCOPE or (
                host.kind == "domain" and host_state == IN_SCOPE
            ):
                states.append(IN_SCOPE)
            else:
                states.append(own)
        else:
            states.append(host_state)
    return states
