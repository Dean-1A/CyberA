"""Namespace-level asset intercept rules (double-gate enforcement).

One rule table serves BOTH gates (design §4.10, user decision replacing the
env deny-list):
- write gate: record_observations rejects hosts matched by a block rule
  (unless an allow rule matches the same host) before any row is written;
- dispatch gate: add_steps rejects Steps whose target assets are
  scope_status=out_of_scope or whose host matches a block rule.

Empty table == no behavior change for any scenario (zero-regression default).
"""

from __future__ import annotations

import ipaddress

from sqlalchemy import select
from sqlalchemy.dialects.mysql import insert

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import namespace


def _normalize(value, kind):
    value = (value or "").strip().lower().rstrip(".")
    if not value:
        return None
    if kind == "cidr":
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return None
    return value


def validate_rule(kind, value, action):
    if kind not in {"domain_suffix", "cidr"}:
        raise ValueError("kind must be domain_suffix or cidr")
    if action not in {"block", "allow"}:
        raise ValueError("action must be block or allow")
    normalized = _normalize(value, kind)
    if not normalized:
        raise ValueError("value must be a nonblank suffix or a valid network")
    return normalized


def upsert_rule(conn, kind, value, action, note=None):
    normalized = validate_rule(kind, value, action)
    statement = insert(t.investigation_intercept_rules).values(
        namespace=namespace(conn),
        kind=kind,
        value=normalized,
        action=action,
        note=note,
        created_at=utc_now(),
    )
    conn.execute(statement.on_duplicate_key_update(pk_id=t.investigation_intercept_rules.c.pk_id))


def load_rules(conn):
    rows = conn.execute(
        select(
            t.investigation_intercept_rules.c.kind,
            t.investigation_intercept_rules.c.value,
            t.investigation_intercept_rules.c.action,
        ).where(
            t.investigation_intercept_rules.c.namespace == namespace(conn)
        )
    ).all()
    blocks = {"domain_suffix": [], "cidr": []}
    allows = {"domain_suffix": [], "cidr": []}
    for kind, value, action in rows:
        bucket = blocks if action == "block" else allows
        if kind in bucket:
            bucket[kind].append(value)
    return {"block": blocks, "allow": allows}


def evaluate_host(host, rules):
    """Return 'block', 'allow' or None for one host (lowercased)."""
    if not rules:
        return None
    host = (host or "").strip().lower()
    if not host:
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    matched_allow = any(
        host == suffix or host.endswith("." + suffix)
        for suffix in rules["allow"]["domain_suffix"]
    ) or (
        address is not None
        and any(
            address in ipaddress.ip_network(cidr, strict=False)
            for cidr in rules["allow"]["cidr"]
        )
    )
    if matched_allow:
        return "allow"
    matched_block = any(
        host == suffix or host.endswith("." + suffix)
        for suffix in rules["block"]["domain_suffix"]
    ) or (
        address is not None
        and any(
            address in ipaddress.ip_network(cidr, strict=False)
            for cidr in rules["block"]["cidr"]
        )
    )
    return "block" if matched_block else None


def blocked_hosts(conn, hosts):
    """Sorted subset of hosts a block rule matches (allow overrides)."""
    rules = load_rules(conn)
    if not any(rules["block"].values()):
        return []
    return sorted(
        {host for host in hosts if evaluate_host(host, rules) == "block"}
    )


def step_target_violations(conn, project_id, asset_ids):
    """Dispatch gate: describe why target assets may not be scheduled."""
    from cyber_agent.scenarios.investigation import repository as repo

    memberships = {
        row["asset_id"]: row["scope_status"]
        for row in conn.execute(
            select(
                t.investigation_project_assets.c.asset_id,
                t.investigation_project_assets.c.scope_status,
            ).where(
                t.investigation_project_assets.c.project_id == project_id,
                t.investigation_project_assets.c.asset_id.in_(asset_ids),
            )
        ).mappings()
    }
    violations = [
        f"{asset_id} out_of_scope"
        for asset_id, status in memberships.items()
        if status == "out_of_scope"
    ]
    known = {
        row["id"]: (row["kind"], row["identity_json"] or {})
        for row in conn.execute(
            select(
                t.investigation_assets.c.id,
                t.investigation_assets.c.kind,
                t.investigation_assets.c.identity_json,
            ).where(t.investigation_assets.c.id.in_(asset_ids))
        ).mappings()
    }
    hosts = set()
    for asset_id in asset_ids:
        entry = known.get(asset_id)
        if not entry:
            continue
        kind, identity = entry
        hosts.add(identity.get("host") or (identity.get("origin") or {}).get("host", ""))
    blocked = blocked_hosts(conn, {host for host in hosts if host})
    for host in blocked:
        violations.append(f"host {host} blocked by intercept rule")
    # Foreign ids keep the existing ownership error instead of ours.
    if set(asset_ids) - set(memberships):
        repo.require_assets(conn, project_id, list(asset_ids))
    return violations
