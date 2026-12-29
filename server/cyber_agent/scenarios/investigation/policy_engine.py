"""Versioned per-project policy engine and egress-gateway policy publisher.

Stores immutable, SHA-256-fingerprinted policy revisions in
``investigation_project_policies``, updates ``investigation_projects`` metadata
(``policy_version`` and ``token_budget_limit``), and publishes a combined
``_scope_policy.json`` snapshot (namespace intercept rules + project scope
declarations + versioned project policies) atomically for the recording egress
gateway's ``ScopeEnforcerAddon``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, StrictBool, field_validator
from sqlalchemy import func, insert, select, update
from sqlalchemy.engine import Connection
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, ResourceMissing
from cyber_agent.core.projects.models import ProjectNotFound
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import namespace, project_scope
from cyber_agent.scenarios.investigation import capability_flags
from cyber_agent.scenarios.investigation.assets import intercept
from cyber_agent.scenarios.investigation.models import StrictModel

LOG = logging.getLogger(__name__)
SCOPE_POLICY_FILE = "_scope_policy.json"
SCHEMA_VERSION = 1
DEFAULT_WRITE_PROTECTION_PATHS: tuple[str, ...] = (
    "/logout",
    "/signout",
    "/password",
    "/delete-account",
)
_REGEX_META_CHARS = frozenset("^$*+?[](){}|\\")

PROJECTS = t.investigation_projects
POLICIES = t.investigation_project_policies
SCOPES = t.investigation_project_scopes
DAST_ENTRIES = t.investigation_dast_entries


def _normalize_domain(raw: str) -> str:
    value = raw.strip().lower().rstrip(".")
    if not value:
        raise ValueError("domain entry must not be blank")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"invalid whitespace/control character in domain: {raw!r}")
    if "/" in value or ":" in value:
        raise ValueError(f"domain must not include scheme, path or port: {raw!r}")
    if value.startswith("*."):
        base = value[2:]
        if not base or "*" in base or "." not in base:
            raise ValueError(f"invalid wildcard domain pattern: {raw!r}")
        return "*." + base
    if "*" in value:
        raise ValueError(f"wildcard only allowed as leading '*.' prefix: {raw!r}")
    return value


def _normalize_cidr(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise ValueError("CIDR entry must not be blank")
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError as exc:
        raise ValueError(f"invalid CIDR network: {raw!r}") from exc


def _normalize_path_rule(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise ValueError("path rule must not be blank")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"invalid control character in path rule: {raw!r}")
    explicit_regex = value.startswith("re:")
    pattern = value[3:] if explicit_regex else value
    is_regex = explicit_regex or any(ch in _REGEX_META_CHARS for ch in pattern)
    if is_regex:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"invalid regex path rule {raw!r}: {exc}") from exc
        return value
    return value if value.startswith("/") else "/" + value


class ProjectPolicySpec(StrictModel):
    """Declarative, versioned project scope, safety, delivery and budget policy."""

    in_scope_domains: list[str] = Field(default_factory=list, max_length=500)
    in_scope_cidrs: list[str] = Field(default_factory=list, max_length=500)
    out_of_scope_domains: list[str] = Field(default_factory=list, max_length=500)
    out_of_scope_cidrs: list[str] = Field(default_factory=list, max_length=500)
    forbidden_paths: list[str] = Field(default_factory=list, max_length=500)
    enforce_gateway_scope: StrictBool = True
    max_rps: float | None = Field(default=None, gt=0.0, le=1000.0)
    max_concurrency: int | None = Field(default=None, ge=1, le=512)
    write_protection_paths: list[str] = Field(
        default_factory=lambda: list(DEFAULT_WRITE_PROTECTION_PATHS),
        max_length=200,
    )
    min_poe_for_verified: int = Field(default=2, ge=1, le=20)
    default_redacted_delivery: StrictBool = True
    token_budget_limit: int | None = Field(default=None, ge=1)
    token_warn_ratio: float = Field(default=0.8, gt=0.0, le=1.0)
    wall_clock_limit_seconds: int | None = Field(default=None, ge=1)

    @field_validator("in_scope_domains", "out_of_scope_domains")
    @classmethod
    def _validate_domains(cls, values: list[str]) -> list[str]:
        return sorted({_normalize_domain(v) for v in values})

    @field_validator("in_scope_cidrs", "out_of_scope_cidrs")
    @classmethod
    def _validate_cidrs(cls, values: list[str]) -> list[str]:
        return sorted({_normalize_cidr(v) for v in values})

    @field_validator("forbidden_paths", "write_protection_paths")
    @classmethod
    def _validate_paths(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        seen: set[str] = set()
        for item in values:
            rule = _normalize_path_rule(item)
            if rule not in seen:
                seen.add(rule)
                normalized.append(rule)
        return normalized


class PolicyRecord(BaseModel):
    """Immutable persisted version of a project policy."""

    project_id: str
    version: int = Field(ge=1)
    policy: ProjectPolicySpec
    policy_sha256: str
    created_by: str
    created_at: datetime


def canonical_policy_json(spec: ProjectPolicySpec | dict[str, Any]) -> str:
    """Deterministic JSON representation used for SHA-256 integrity digests."""
    model = spec if isinstance(spec, ProjectPolicySpec) else ProjectPolicySpec.model_validate(spec)
    return json.dumps(
        model.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def canonical_policy_sha256(spec: ProjectPolicySpec | dict[str, Any]) -> str:
    """SHA-256 hex digest of a canonicalized ``ProjectPolicySpec``."""
    return hashlib.sha256(canonical_policy_json(spec).encode("utf-8")).hexdigest()


def verify_policy_integrity(record: PolicyRecord) -> bool:
    """Verify that a persisted policy's payload still matches its stored SHA-256."""
    return canonical_policy_sha256(record.policy) == record.policy_sha256


def _row_to_record(row: Any) -> PolicyRecord:
    raw_policy = row["policy_json"]
    if isinstance(raw_policy, (str, bytes)):
        raw_policy = json.loads(raw_policy)
    return PolicyRecord(
        project_id=row["project_id"],
        version=int(row["version"]),
        policy=ProjectPolicySpec.model_validate(raw_policy or {}),
        policy_sha256=row["policy_sha256"],
        created_by=row["created_by"],
        created_at=row["created_at"],
    )


def _is_missing_schema_error(exc: BaseException) -> bool:
    if not isinstance(exc, (OperationalError, ProgrammingError)):
        return False
    orig = getattr(exc, "orig", None)
    args = getattr(orig, "args", ()) if orig is not None else ()
    if args and isinstance(args[0], int):
        return args[0] in (1146, 1054)
    msg = str(orig if orig is not None else exc).lower()
    return "no such table" in msg or "no such column" in msg


def _lock_project_row(conn: Connection, project_id: str) -> None:
    from cyber_agent.scenarios.investigation import repository as repo

    try:
        repo.scope(conn, project_id, lock=True)
        return
    except (ProjectNotFound, repo.SolvingNotFound) as exc:
        raise ResourceMissing(f"project {project_id} not found") from exc
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
    exists = conn.execute(
        select(PROJECTS.c.project_id)
        .where(PROJECTS.c.project_id == project_id)
        .with_for_update()
    ).scalar_one_or_none()
    if exists is None:
        raise ResourceMissing(f"project {project_id} not found")


def save_policy(
    conn: Connection,
    project_id: str,
    spec: ProjectPolicySpec | dict[str, Any],
    *,
    created_by: str = "operator",
) -> PolicyRecord:
    """Persist an immutable next policy revision and update project metadata."""
    if (
        not isinstance(project_id, str)
        or not project_id.strip()
        or len(project_id) > 128
        or not project_id.isascii()
    ):
        raise InvalidInput("project_id must be a non-empty ASCII string up to 128 characters")
    actor = (created_by or "").strip()
    if not actor or len(actor) > 128:
        raise InvalidInput("created_by must be a non-empty string up to 128 characters")
    try:
        validated = (
            spec
            if isinstance(spec, ProjectPolicySpec)
            else ProjectPolicySpec.model_validate(spec)
        )
    except Exception as exc:
        raise InvalidInput(f"invalid project policy: {exc}") from exc

    _lock_project_row(conn, project_id)

    max_version = conn.execute(
        select(func.max(POLICIES.c.version)).where(POLICIES.c.project_id == project_id)
    ).scalar_one_or_none()
    next_version = (int(max_version) if max_version is not None else 0) + 1

    payload = validated.model_dump(mode="json")
    digest = canonical_policy_sha256(validated)
    now = utc_now()

    conn.execute(
        insert(POLICIES).values(
            project_id=project_id,
            version=next_version,
            policy_json=payload,
            policy_sha256=digest,
            created_by=actor,
            created_at=now,
        )
    )
    conn.execute(
        update(PROJECTS)
        .where(PROJECTS.c.project_id == project_id)
        .values(
            policy_version=next_version,
            token_budget_limit=validated.token_budget_limit,
        )
    )
    return PolicyRecord(
        project_id=project_id,
        version=next_version,
        policy=validated,
        policy_sha256=digest,
        created_by=actor,
        created_at=now,
    )


def current_policy(conn: Connection, project_id: str) -> PolicyRecord | None:
    """Return the latest persisted policy revision for a project, or None."""
    row = (
        conn.execute(
            select(
                POLICIES.c.project_id,
                POLICIES.c.version,
                POLICIES.c.policy_json,
                POLICIES.c.policy_sha256,
                POLICIES.c.created_by,
                POLICIES.c.created_at,
            )
            .where(POLICIES.c.project_id == project_id)
            .order_by(POLICIES.c.version.desc())
            .limit(1)
        )
        .mappings()
        .first()
    )
    return _row_to_record(row) if row is not None else None


def policy_history(conn: Connection, project_id: str) -> list[PolicyRecord]:
    """Return all persisted policy revisions for a project, newest first."""
    rows = (
        conn.execute(
            select(
                POLICIES.c.project_id,
                POLICIES.c.version,
                POLICIES.c.policy_json,
                POLICIES.c.policy_sha256,
                POLICIES.c.created_by,
                POLICIES.c.created_at,
            )
            .where(POLICIES.c.project_id == project_id)
            .order_by(POLICIES.c.version.desc())
        )
        .mappings()
        .all()
    )
    return [_row_to_record(row) for row in rows]


def _entry_host_to_scope(entry_host: str | None) -> tuple[str | None, str | None]:
    """Classify an entry host as either a normalized domain or host CIDR."""
    raw = (entry_host or "").strip().strip("[]").rstrip(".")
    if not raw:
        return None, None
    try:
        addr = ipaddress.ip_address(raw)
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        prefix = 32 if addr.version == 4 else 128
        return None, f"{addr}/{prefix}"
    except ValueError:
        return raw.lower(), None


def build_gateway_policy_payload(conn: Connection) -> dict[str, Any]:
    """Build the full ``_scope_policy.json`` structure from committed DB tables."""
    raw_rules = intercept.load_rules(conn)
    intercept_rules = {
        "allow": {
            "domain_suffix": sorted(set(raw_rules["allow"]["domain_suffix"])),
            "cidr": sorted(set(raw_rules["allow"]["cidr"])),
        },
        "block": {
            "domain_suffix": sorted(set(raw_rules["block"]["domain_suffix"])),
            "cidr": sorted(set(raw_rules["block"]["cidr"])),
        },
    }

    # Scope gateway policy publication to the active namespace when `projects` table exists.
    has_projects_table = True
    try:
        has_ns_projects = (
            conn.execute(
                select(t.projects.c.id)
                .where(t.projects.c.namespace == namespace(conn))
                .limit(1)
            ).first()
            is not None
        )
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        has_projects_table = False
        has_ns_projects = True

    if has_projects_table and not has_ns_projects:
        return {
            "schema_version": SCHEMA_VERSION,
            "intercept_rules": intercept_rules,
            "projects": {},
        }

    proj_stmt = select(
        PROJECTS.c.project_id,
        PROJECTS.c.policy_version,
        PROJECTS.c.capability_flags_json,
    ).order_by(PROJECTS.c.project_id)
    if has_projects_table:
        proj_stmt = proj_stmt.where(project_scope(conn, PROJECTS.c.project_id))
    project_rows = conn.execute(proj_stmt).mappings().all()
    project_meta: dict[str, dict[str, Any]] = {}
    for row in project_rows:
        flags = row["capability_flags_json"]
        if isinstance(flags, (str, bytes)):
            flags = json.loads(flags)
        project_meta[row["project_id"]] = {
            "policy_version": int(row["policy_version"] or 1),
            "flags": flags if isinstance(flags, dict) else None,
        }

    latest_policies: dict[str, PolicyRecord] = {}
    latest_ver_stmt = select(
        POLICIES.c.project_id.label("project_id"),
        func.max(POLICIES.c.version).label("max_version"),
    ).group_by(POLICIES.c.project_id)
    if has_projects_table:
        latest_ver_stmt = latest_ver_stmt.where(
            project_scope(conn, POLICIES.c.project_id)
        )
    latest_ver = latest_ver_stmt.subquery()
    policy_rows = (
        conn.execute(
            select(
                POLICIES.c.project_id,
                POLICIES.c.version,
                POLICIES.c.policy_json,
                POLICIES.c.policy_sha256,
                POLICIES.c.created_by,
                POLICIES.c.created_at,
            )
            .join(
                latest_ver,
                (POLICIES.c.project_id == latest_ver.c.project_id)
                & (POLICIES.c.version == latest_ver.c.max_version),
            )
            .order_by(POLICIES.c.project_id.asc())
        )
        .mappings()
        .all()
    )
    for row in policy_rows:
        latest_policies[row["project_id"]] = _row_to_record(row)

    scopes_by_project: dict[str, dict[str, set[str]]] = {}
    scope_stmt = select(SCOPES.c.project_id, SCOPES.c.kind, SCOPES.c.value).order_by(
        SCOPES.c.project_id, SCOPES.c.pk_id
    )
    if has_projects_table:
        scope_stmt = scope_stmt.where(project_scope(conn, SCOPES.c.project_id))
    scope_rows = conn.execute(scope_stmt).all()
    for pid, kind, value in scope_rows:
        bucket = scopes_by_project.setdefault(
            pid,
            {
                "domain_suffix": set(),
                "cidr": set(),
                "exclude": set(),
                "asset_override_ids": set(),
            },
        )
        if kind == "domain_suffix":
            cleaned = (value or "").strip().lower().rstrip(".")
            if cleaned:
                bucket["domain_suffix"].add(cleaned)
        elif kind == "cidr":
            try:
                bucket["cidr"].add(str(ipaddress.ip_network((value or "").strip(), strict=False)))
            except ValueError:
                pass
        elif kind == "exclude":
            cleaned = (value or "").strip().lower().rstrip(".")
            if cleaned:
                bucket["exclude"].add(cleaned)
        elif kind == "asset_override":
            raw_val = (value or "").strip()
            aid, sep, _rest = raw_val.partition(":")
            if sep and aid:
                bucket["asset_override_ids"].add(aid)

    override_out_by_project: dict[str, tuple[set[str], set[str]]] = {}
    override_in_by_project: dict[str, tuple[set[str], set[str]]] = {}
    override_asset_ids_by_project: dict[str, set[str]] = {
        pid: bucket["asset_override_ids"]
        for pid, bucket in scopes_by_project.items()
        if bucket["asset_override_ids"]
    }
    if override_asset_ids_by_project:
        try:
            asset_stmt = (
                select(
                    t.investigation_project_assets.c.project_id,
                    t.investigation_project_assets.c.asset_id,
                    t.investigation_project_assets.c.scope_status,
                    t.investigation_assets.c.identity_json,
                )
                .join(
                    t.investigation_assets,
                    t.investigation_assets.c.id
                    == t.investigation_project_assets.c.asset_id,
                )
                .where(
                    t.investigation_project_assets.c.project_id.in_(
                        sorted(override_asset_ids_by_project)
                    ),
                    t.investigation_project_assets.c.scope_status.in_(
                        ("out_of_scope", "in_scope")
                    ),
                    t.investigation_assets.c.kind.in_(("domain", "ip", "web_origin")),
                )
            )
            for pid, aid, scope_status, raw_identity in conn.execute(asset_stmt).all():
                if aid not in override_asset_ids_by_project.get(pid, ()):
                    continue
                identity = raw_identity
                if isinstance(identity, (str, bytes)):
                    identity = json.loads(identity)
                host = identity.get("host") if isinstance(identity, dict) else None
                dom, cidr = _entry_host_to_scope(host)
                target_map = (
                    override_out_by_project
                    if scope_status == "out_of_scope"
                    else override_in_by_project
                )
                doms, cidrs = target_map.setdefault(pid, (set(), set()))
                if dom:
                    doms.add(dom)
                if cidr:
                    cidrs.add(cidr)
        except (OperationalError, ProgrammingError) as exc:
            if not _is_missing_schema_error(exc):
                raise

    entries_by_project: dict[str, str] = {}
    entry_stmt = select(DAST_ENTRIES.c.project_id, DAST_ENTRIES.c.entry_host)
    if has_projects_table:
        entry_stmt = entry_stmt.where(project_scope(conn, DAST_ENTRIES.c.project_id))
    entry_rows = conn.execute(entry_stmt).all()
    for pid, entry_host in entry_rows:
        if entry_host:
            entries_by_project[pid] = entry_host

    all_projects = sorted(
        set(project_meta) | set(latest_policies) | set(scopes_by_project) | set(entries_by_project)
    )
    compiled_projects: dict[str, dict[str, Any]] = {}
    for pid in all_projects:
        meta = project_meta.get(pid, {"policy_version": 1, "flags": None})
        policy_enabled = capability_flags.is_enabled(meta["flags"], "policy_enforcement")
        record = latest_policies.get(pid)
        declared = scopes_by_project.get(
            pid, {"domain_suffix": set(), "cidr": set(), "exclude": set()}
        )
        entry_domain, entry_cidr = _entry_host_to_scope(entries_by_project.get(pid))
        override_out_domains, override_out_cidrs = override_out_by_project.get(
            pid, (set(), set())
        )
        override_in_domains, override_in_cidrs = override_in_by_project.get(
            pid, (set(), set())
        )

        in_domains = set(declared["domain_suffix"])
        in_cidrs = set(declared["cidr"])
        out_domains = (set(declared["exclude"]) | override_out_domains) - override_in_domains
        out_cidrs = set(override_out_cidrs) - override_in_cidrs
        if entry_domain:
            in_domains.add(entry_domain)
        if entry_cidr:
            in_cidrs.add(entry_cidr)

        if record is not None:
            spec = record.policy
            in_domains.update(spec.in_scope_domains)
            in_cidrs.update(spec.in_scope_cidrs)
            out_domains.update(spec.out_of_scope_domains)
            out_cidrs.update(spec.out_of_scope_cidrs)
            compiled_projects[pid] = {
                "policy_version": record.version,
                "policy_sha256": record.policy_sha256,
                "enforce_scope": bool(spec.enforce_gateway_scope and policy_enabled),
                "in_scope_domains": sorted(in_domains),
                "in_scope_cidrs": sorted(in_cidrs),
                "out_of_scope_domains": sorted(out_domains),
                "out_of_scope_cidrs": sorted(out_cidrs),
                "forbidden_paths": list(spec.forbidden_paths) if policy_enabled else [],
                "write_protection_enabled": bool(spec.write_protection_paths and policy_enabled),
                "write_protection_paths": (
                    list(spec.write_protection_paths) if policy_enabled else []
                ),
            }
        elif in_domains or in_cidrs or out_domains or out_cidrs:
            compiled_projects[pid] = {
                "policy_version": meta["policy_version"],
                "policy_sha256": "",
                "enforce_scope": bool((in_domains or in_cidrs) and policy_enabled),
                "in_scope_domains": sorted(in_domains),
                "in_scope_cidrs": sorted(in_cidrs),
                "out_of_scope_domains": sorted(out_domains),
                "out_of_scope_cidrs": sorted(out_cidrs),
                "forbidden_paths": [],
                "write_protection_enabled": bool(policy_enabled),
                "write_protection_paths": (
                    list(DEFAULT_WRITE_PROTECTION_PATHS) if policy_enabled else []
                ),
            }

    return {
        "schema_version": SCHEMA_VERSION,
        "intercept_rules": intercept_rules,
        "projects": compiled_projects,
    }


def republish_gateway_policies(
    database_or_conn: Any,
    *,
    traffic_root: Path | str | None = None,
) -> dict[str, Any] | None:
    """Publish ``_scope_policy.json`` atomically for the egress gateway.

    Accepts either a SQLAlchemy ``Connection`` or a ``Database`` object exposing
    ``.connection()``. Returns the published payload, or ``None`` when traffic
    recording is not configured or publishing fails.
    """
    from cyber_agent.scenarios.investigation import traffic

    directory = Path(traffic_root) if traffic_root is not None else traffic.root()
    if directory is None:
        return None

    try:
        if isinstance(database_or_conn, Connection) or (
            hasattr(database_or_conn, "execute")
            and not callable(getattr(database_or_conn, "connection", None))
        ):
            payload = build_gateway_policy_payload(database_or_conn)
        elif callable(getattr(database_or_conn, "connection", None)):
            with database_or_conn.connection() as conn:
                payload = build_gateway_policy_payload(conn)
        else:
            raise TypeError(
                "republish_gateway_policies expects a SQLAlchemy Connection or Database"
            )
    except Exception as exc:
        LOG.warning("could not build gateway scope policies: %s", exc)
        return None

    return payload if traffic.publish_json(directory / SCOPE_POLICY_FILE, payload) else None
