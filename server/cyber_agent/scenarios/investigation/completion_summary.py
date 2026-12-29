"""Unified completion summary, coverage denominator, and offline report evidence cards.

Single server source-of-truth consumed by:
- GET /api/projects (Home list)
- GET /api/projects/{project_id} (Investigation detail & GraphHeader)
- GET /api/projects/{project_id}/report/final/saved (Final report)
- GET /api/projects/{project_id}/report/evidence-card (Offline evidence card drawer)
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.projects.repository import get_project
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import traffic, traffic_evidence
from cyber_agent.scenarios.investigation.assets import risk_coverage
from cyber_agent.scenarios.investigation.assets.coverage import (
    EXCLUSION_CLAIM_PREFIX,
    cited_probe_id,
    run_probe,
)
from cyber_agent.scenarios.investigation.assets.models import EXCLUSION_REASONS
from cyber_agent.scenarios.investigation.project_outcomes import HUMAN_REVIEW_STATUSES

TERMINAL_STATUSES = frozenset({"completed", "timed_out", "failed"})
VALID_COMPLETED_OUTCOMES = frozenset(
    {
        "goal_met",
        "converged",
        "converged_no_findings",
        "completed_with_unverified_gaps",
    }
)

FACT_EVIDENCE_MAX_CHARS = 4000
LINKED_FACT_EVIDENCE_MAX_CHARS = 1200

_SENSITIVE_HEADER_LINE_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_-]+)\s*:\s*(?P<value>.*)$"
)
_SCHEME_AUTH_HEADERS = frozenset({"authorization", "proxy-authorization"})
_DIRECT_SECRET_HEADERS = frozenset(
    {"x-api-key", "api-key", "x-auth-token", "x-access-token"}
)


_EXCLUDED_ASSET_ROLES = ("imported", "passive")
_TARGET_ASSET_KINDS = ("web_origin", "endpoint")


def _is_missing_schema_error(exc: BaseException) -> bool:
    """Return True ONLY for missing-table / missing-column schema errors."""
    if not isinstance(exc, (OperationalError, ProgrammingError)):
        return False
    orig = getattr(exc, "orig", None)
    args = getattr(orig, "args", ()) if orig is not None else ()
    if args and isinstance(args[0], int):
        return args[0] in (1146, 1054)
    msg = str(orig if orig is not None else exc).lower()
    return "no such table" in msg or "no such column" in msg


def _as_mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, (str, bytes)):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, Mapping) else {}
    return {}


def _project_id_and_status(project: Any) -> tuple[str, str]:
    if isinstance(project, Mapping):
        pid = str(project["id"])
        raw_status = project.get("status", "")
    else:
        pid = str(project.id)
        raw_status = getattr(project, "status", "")
    status = raw_status.value if hasattr(raw_status, "value") else str(raw_status)
    return pid, status


def _human_review_status(entry: Any, *, legacy_outcome: bool = False) -> str | None:
    """Prefer the canonical review over older, flat snapshot fields."""
    if isinstance(entry, Mapping):
        nested = _as_mapping(entry.get("human_review"))
        status = nested.get("status") or entry.get("human_review_status")
        if not status and legacy_outcome:
            status = entry.get("status")
            if not status and entry.get("confirmed") is True:
                status = "confirmed"
    else:
        status = entry
    if isinstance(status, str) and status in HUMAN_REVIEW_STATUSES:
        return status
    return None


def _review_statuses(finding_reviews: Any) -> dict[int, str]:
    """Normalize keyed snapshots and the older list format for all three views."""
    if isinstance(finding_reviews, (str, bytes)):
        try:
            finding_reviews = json.loads(finding_reviews)
        except (TypeError, ValueError):
            return {}
    if isinstance(finding_reviews, Mapping):
        items = finding_reviews.items()
    elif isinstance(finding_reviews, list):
        items = (
            (item.get("finding_id", item.get("id")), item)
            for item in finding_reviews
            if isinstance(item, Mapping)
        )
    else:
        return {}
    statuses: dict[int, str] = {}
    for key, value in items:
        try:
            fid = int(str(key).lstrip("#"))
        except ValueError:
            continue
        if status := _human_review_status(value, legacy_outcome=True):
            statuses[fid] = status
    return statuses


def _latest_completion_from_detail(detail: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(detail, Mapping):
        return None
    intents = detail.get("intents")
    if not isinstance(intents, Sequence):
        return None
    for intent in reversed(intents):
        if isinstance(intent, Mapping) and intent.get("to") == "goal":
            execution = intent.get("execution")
            if isinstance(execution, Mapping) and isinstance(
                execution.get("completion"), Mapping
            ):
                return dict(execution["completion"])
    return None


def _normalize_goal_outcome(
    *,
    run_status: str,
    raw_outcome: str | None,
    reported_count: int,
    coverage_gaps: int,
) -> Literal[
    "goal_met",
    "converged",
    "converged_no_findings",
    "completed_with_unverified_gaps",
    "timed_out",
    "in_progress",
    "failed",
]:
    if run_status == "timed_out":
        return "timed_out"
    if run_status == "failed":
        return "failed"
    if run_status != "completed":
        return "in_progress"
    if raw_outcome == "completed_with_gaps":
        return "completed_with_unverified_gaps"
    if raw_outcome in VALID_COMPLETED_OUTCOMES:
        return raw_outcome  # type: ignore[return-value]
    if coverage_gaps > 0:
        return "completed_with_unverified_gaps"
    if reported_count == 0:
        return "converged_no_findings"
    return "converged"


def _classify_outcome_category(
    *,
    run_status: str,
    goal_outcome: str,
    ledger_empty: bool,
    reported_count: int,
    machine_reproduced_count: int,
    coverage_gaps: int,
) -> Literal[
    "empty_ledger",
    "zero_reported",
    "reported_zero_verified",
    "achieved_with_gaps",
    "verified_complete",
    "in_progress",
]:
    if run_status not in TERMINAL_STATUSES:
        return "in_progress"
    if ledger_empty and reported_count == 0:
        return "empty_ledger"
    if reported_count > 0 and machine_reproduced_count == 0:
        return "reported_zero_verified"
    if coverage_gaps > 0 or goal_outcome == "completed_with_unverified_gaps":
        return "achieved_with_gaps"
    if reported_count == 0:
        return "zero_reported"
    return "verified_complete"


def _scope_label(
    *,
    in_scope_assets: int,
    total_assets: int,
    tested_assets: int,
    risk_entries: int,
) -> str:
    if in_scope_assets == 0 and risk_entries == 0:
        return "空台账（无范围内资产/覆盖项）"
    return (
        f"范围内资产 {tested_assets}/{in_scope_assets}"
        f"（总资产 {total_assets} · 风险项 {risk_entries}）"
    )


def _assemble_summary(
    *,
    run_status: str,
    raw_outcome: str | None,
    reported_count: int,
    machine_reproduced_count: int,
    human_confirmed_count: int,
    coverage_gaps: int,
    in_scope_assets: int,
    total_assets: int,
    tested_assets: int,
    risk_entries: int,
) -> dict[str, Any]:
    ledger_empty = in_scope_assets == 0 and risk_entries == 0
    goal_outcome = _normalize_goal_outcome(
        run_status=run_status,
        raw_outcome=raw_outcome,
        reported_count=reported_count,
        coverage_gaps=coverage_gaps,
    )
    outcome_category = _classify_outcome_category(
        run_status=run_status,
        goal_outcome=goal_outcome,
        ledger_empty=ledger_empty,
        reported_count=reported_count,
        machine_reproduced_count=machine_reproduced_count,
        coverage_gaps=coverage_gaps,
    )
    return {
        "run_status": run_status,
        "goal_outcome": goal_outcome,
        "outcome_category": outcome_category,
        "reported_count": reported_count,
        "machine_reproduced_count": machine_reproduced_count,
        "human_confirmed_count": human_confirmed_count,
        "coverage_gaps": coverage_gaps,
        "denominator_scope": {
            "in_scope_assets": in_scope_assets,
            "total_assets": total_assets,
            "tested_assets": tested_assets,
            "risk_entries": risk_entries,
            "scope_label": _scope_label(
                in_scope_assets=in_scope_assets,
                total_assets=total_assets,
                tested_assets=tested_assets,
                risk_entries=risk_entries,
            ),
        },
        "ledger_empty": ledger_empty,
    }


@dataclass(slots=True)
class _FindingStats:
    reported: int = 0
    reproduced: int = 0
    reviews: dict[int, str | None] = field(default_factory=dict)

    def confirmed_count(self, snapshot: Any) -> int:
        # A later rejection must undo a legacy confirmation. Reviews of removed
        # or false-positive rows must never increase the reported denominator.
        latest = _review_statuses(snapshot)
        return sum(
            latest.get(fid, status) == "confirmed"
            for fid, status in self.reviews.items()
        )


def _query_finding_stats(conn, project_ids: Sequence[str]) -> dict[str, _FindingStats]:
    stats = {pid: _FindingStats() for pid in project_ids}
    sf, fc = t.security_findings, t.investigation_finding_context
    try:
        rows = conn.execute(
            select(sf.c.project_id, sf.c.id, sf.c.verification_status, fc.c.details_json)
            .outerjoin(
                fc,
                (fc.c.finding_id == sf.c.id) & (fc.c.project_id == sf.c.project_id),
            )
            .where(sf.c.project_id.in_(project_ids))
        ).mappings()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        # Older/minimal schemas only expose the raw count.
        try:
            for pid, count in conn.execute(
                select(sf.c.project_id, func.count())
                .where(sf.c.project_id.in_(project_ids))
                .group_by(sf.c.project_id)
            ):
                stats[str(pid)].reported = int(count)
        except (OperationalError, ProgrammingError) as inner_exc:
            if not _is_missing_schema_error(inner_exc):
                raise
        return stats

    for row in rows:
        status = row["verification_status"]
        if status == "false_positive":
            continue
        item = stats[str(row["project_id"])]
        item.reported += 1
        details = _as_mapping(row["details_json"])
        if status == "verified" or details.get("machine_reproduced") is True:
            item.reproduced += 1
        item.reviews[int(row["id"])] = _human_review_status(details)
    return stats


def _query_latest_outcome_row(conn, project_id: str) -> Mapping[str, Any] | None:
    outcomes = t.investigation_project_outcomes
    try:
        return (
            conn.execute(
                select(
                    outcomes.c.goal_outcome,
                    outcomes.c.finding_reviews_json,
                )
                .where(outcomes.c.project_id == project_id)
                .order_by(outcomes.c.version.desc(), outcomes.c.pk_id.desc())
                .limit(1)
            )
            .mappings()
            .one_or_none()
        )
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        return None


def _query_latest_completion_intent(conn, project_id: str) -> dict[str, Any] | None:
    intents = t.investigation_intents
    try:
        exec_json = conn.execute(
            select(intents.c.execution_json)
            .where(
                intents.c.project_id == project_id,
                intents.c.to_fact_id == "goal",
            )
            .order_by(intents.c.pk_id.desc())
            .limit(1)
        ).scalar_one_or_none()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        return None
    parsed = _as_mapping(exec_json)
    if isinstance(parsed.get("completion"), Mapping):
        return dict(parsed["completion"])
    return None


def _asset_members_with_targets(project_ids: Sequence[str]):
    """Classify rows before grouping, without correlated JSON reads in aggregates."""
    pa, a = t.investigation_project_assets, t.investigation_assets
    # A service can have several matching origins. Collapse the join keys first
    # so duplicate host/port pairs cannot multiply the denominator or leak
    # across projects. The derived table also works with MySQL 5.7 strict GROUP BY.
    origins = (
        select(
            pa.c.project_id,
            a.c.identity_json["host"].as_string().label("host"),
            a.c.identity_json["port"].as_string().label("port"),
        )
        .select_from(pa.join(a, a.c.id == pa.c.asset_id))
        .where(pa.c.project_id.in_(project_ids), a.c.kind == "web_origin")
        .distinct()
        .subquery("cs_origins")
    )
    members = pa.outerjoin(a, a.c.id == pa.c.asset_id).outerjoin(
        origins,
        (origins.c.project_id == pa.c.project_id)
        & (a.c.kind == "service")
        & (a.c.identity_json["transport"].as_string() == "tcp")
        & (origins.c.host == a.c.identity_json["host"].as_string())
        & (origins.c.port == a.c.identity_json["port"].as_string()),
    )
    is_target = or_(
        a.c.kind.in_(_TARGET_ASSET_KINDS),
        (a.c.kind == "service") & origins.c.project_id.is_(None),
    )
    return members, is_target


def _batch_covered_assets_subquery(project_ids: Sequence[str]):
    f, fa = t.investigation_facts, t.investigation_fact_assets
    obs = t.investigation_asset_observations
    probe = obs.alias("batch_coverage_probe")

    verified = (
        select(
            fa.c.project_id.label("project_id"),
            fa.c.asset_id.label("asset_id"),
        )
        .join(f, (f.c.project_id == fa.c.project_id) & (f.c.id == fa.c.fact_id))
        .where(
            fa.c.project_id.in_(project_ids),
            f.c.withdrawn_at.is_(None),
            ~f.c.claim.startswith(EXCLUSION_CLAIM_PREFIX, autoescape=True),
        )
    )
    excluded = select(
        obs.c.project_id.label("project_id"),
        obs.c.asset_id.label("asset_id"),
    ).where(
        obs.c.project_id.in_(project_ids),
        obs.c.source_kind == "agent_exclusion",
        obs.c.run_id.isnot(None),
        ~obs.c.run_id.like("system:%"),
        obs.c.attributes_json["reason_code"].as_string().in_(EXCLUSION_REASONS),
        func.length(func.trim(obs.c.attributes_json["rationale"].as_string())) > 0,
        func.length(func.trim(obs.c.attributes_json["retest_when"].as_string())) > 0,
        select(probe.c.id)
        .where(
            probe.c.project_id == obs.c.project_id,
            probe.c.asset_id == obs.c.asset_id,
            probe.c.id == cited_probe_id(),
            probe.c.pk_id < obs.c.pk_id,
            run_probe(probe),
        )
        .exists(),
    )
    return verified.union(excluded).subquery()


def _query_asset_denominators_batch(
    conn, project_ids: Sequence[str]
) -> dict[str, tuple[int, int, int]]:
    """Batch-compute (in_scope_assets, total_assets, tested_assets) per project.

    Aligns the in-scope denominator with DAST target semantics:
    - Excludes non-target roles ``imported`` and ``passive``.
    - Excludes recon-only ``domain``/``ip`` and TCP services shadowed by a
      ``web_origin`` whenever ``web_origin``/``endpoint``/standalone ``service``
      assets exist for the project.
    - Uses at most two batched queries across all ``project_ids`` (zero N+1).
    """
    result: dict[str, tuple[int, int, int]] = {pid: (0, 0, 0) for pid in project_ids}
    if not project_ids:
        return result

    pa = t.investigation_project_assets
    is_excluded_role = func.coalesce(pa.c.role, "").in_(_EXCLUDED_ASSET_ROLES)
    is_in_scope_eligible = (pa.c.scope_status == "in_scope") & ~is_excluded_role

    total_by_id: dict[str, int] = {pid: 0 for pid in project_ids}
    target_by_id: dict[str, int] = {pid: 0 for pid in project_ids}
    eligible_by_id: dict[str, int] = {pid: 0 for pid in project_ids}
    has_assets_table = True

    try:
        members, is_target_kind = _asset_members_with_targets(project_ids)
        rows = (
            conn.execute(
                select(
                    pa.c.project_id,
                    func.count().label("total_assets"),
                    func.sum(
                        case((is_in_scope_eligible & is_target_kind, 1), else_=0)
                    ).label("in_scope_targets"),
                    func.sum(
                        case((is_in_scope_eligible, 1), else_=0)
                    ).label("in_scope_eligible"),
                )
                .select_from(members)
                .where(pa.c.project_id.in_(project_ids))
                .group_by(pa.c.project_id)
            )
            .mappings()
            .all()
        )
        for row in rows:
            pid = str(row["project_id"])
            total_by_id[pid] = int(row["total_assets"] or 0)
            target_by_id[pid] = int(row["in_scope_targets"] or 0)
            eligible_by_id[pid] = int(row["in_scope_eligible"] or 0)
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        has_assets_table = False
        try:
            rows = (
                conn.execute(
                    select(
                        pa.c.project_id,
                        func.count().label("total_assets"),
                        func.sum(
                            case((is_in_scope_eligible, 1), else_=0)
                        ).label("in_scope_eligible"),
                    )
                    .where(pa.c.project_id.in_(project_ids))
                    .group_by(pa.c.project_id)
                )
                .mappings()
                .all()
            )
        except (OperationalError, ProgrammingError) as inner_exc:
            if not _is_missing_schema_error(inner_exc):
                raise
            return result
        for row in rows:
            pid = str(row["project_id"])
            total_by_id[pid] = int(row["total_assets"] or 0)
            eligible_by_id[pid] = int(row["in_scope_eligible"] or 0)

    active_pids = [pid for pid in project_ids if eligible_by_id[pid] > 0]
    tested_target_by_id: dict[str, int] = {pid: 0 for pid in project_ids}
    tested_eligible_by_id: dict[str, int] = {pid: 0 for pid in project_ids}

    if active_pids:
        try:
            covered = _batch_covered_assets_subquery(active_pids)
            if has_assets_table:
                members, is_target_kind = _asset_members_with_targets(active_pids)
                tested_rows = (
                    conn.execute(
                        select(
                            pa.c.project_id,
                            func.count(
                                func.distinct(
                                    case((is_target_kind, pa.c.asset_id), else_=None)
                                )
                            ).label("tested_targets"),
                            func.count(func.distinct(pa.c.asset_id)).label(
                                "tested_eligible"
                            ),
                        )
                        .select_from(
                            members.join(
                                covered,
                                (pa.c.project_id == covered.c.project_id)
                                & (pa.c.asset_id == covered.c.asset_id),
                            )
                        )
                        .where(
                            pa.c.project_id.in_(active_pids),
                            is_in_scope_eligible,
                        )
                        .group_by(pa.c.project_id)
                    )
                    .mappings()
                    .all()
                )
                for row in tested_rows:
                    pid = str(row["project_id"])
                    tested_target_by_id[pid] = int(row["tested_targets"] or 0)
                    tested_eligible_by_id[pid] = int(row["tested_eligible"] or 0)
            else:
                tested_rows = (
                    conn.execute(
                        select(
                            pa.c.project_id,
                            func.count(func.distinct(pa.c.asset_id)).label(
                                "tested_eligible"
                            ),
                        )
                        .select_from(
                            pa.join(
                                covered,
                                (pa.c.project_id == covered.c.project_id)
                                & (pa.c.asset_id == covered.c.asset_id),
                            )
                        )
                        .where(
                            pa.c.project_id.in_(active_pids),
                            is_in_scope_eligible,
                        )
                        .group_by(pa.c.project_id)
                    )
                    .mappings()
                    .all()
                )
                for row in tested_rows:
                    pid = str(row["project_id"])
                    tested_eligible_by_id[pid] = int(row["tested_eligible"] or 0)
        except (OperationalError, ProgrammingError) as exc:
            if not _is_missing_schema_error(exc):
                raise

    for pid in project_ids:
        if target_by_id[pid] > 0:
            result[pid] = (
                target_by_id[pid],
                total_by_id[pid],
                tested_target_by_id[pid],
            )
        else:
            result[pid] = (
                eligible_by_id[pid],
                total_by_id[pid],
                tested_eligible_by_id[pid],
            )
    return result


def _query_asset_denominator(conn, project_id: str) -> tuple[int, int, int]:
    """Return (in_scope_assets, total_assets, tested_assets)."""
    return _query_asset_denominators_batch(conn, [project_id])[project_id]


def _query_risk_coverage(
    conn, project_id: str, completion_snapshot: Mapping[str, Any] | None
) -> tuple[int, int]:
    """Return (risk_entries, coverage_gaps)."""
    try:
        counts = risk_coverage.counts(conn, project_id)
        entries = int(counts.get("entries", 0))
        gaps = int(counts.get("gaps", 0))
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
        entries, gaps = 0, 0
    if entries == 0 and isinstance(completion_snapshot, Mapping):
        snap_rc = completion_snapshot.get("risk_coverage")
        if isinstance(snap_rc, Mapping):
            entries = int(snap_rc.get("entries", 0) or 0)
            gaps = int(snap_rc.get("gaps", 0) or 0)
    return entries, gaps


def build_completion_summary(
    conn, project: Any, detail: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Single server source-of-truth completion summary for a project."""
    project_id, run_status = _project_id_and_status(project)
    stats = _query_finding_stats(conn, [project_id])[project_id]
    outcome_row = _query_latest_outcome_row(conn, project_id)
    human_confirmed = stats.confirmed_count(
        outcome_row["finding_reviews_json"] if outcome_row is not None else None
    )

    completion_snap = _latest_completion_from_detail(detail)
    if completion_snap is None:
        completion_snap = _query_latest_completion_intent(conn, project_id)

    raw_outcome: str | None = None
    if isinstance(completion_snap, Mapping) and completion_snap.get("outcome"):
        raw_outcome = str(completion_snap["outcome"])
    elif outcome_row is not None and outcome_row.get("goal_outcome"):
        raw_outcome = str(outcome_row["goal_outcome"])

    in_scope_assets, total_assets, tested_assets = _query_asset_denominator(
        conn, project_id
    )
    risk_entries, coverage_gaps = _query_risk_coverage(
        conn, project_id, completion_snap
    )

    return _assemble_summary(
        run_status=run_status,
        raw_outcome=raw_outcome,
        reported_count=stats.reported,
        machine_reproduced_count=stats.reproduced,
        human_confirmed_count=human_confirmed,
        coverage_gaps=coverage_gaps,
        in_scope_assets=in_scope_assets,
        total_assets=total_assets,
        tested_assets=tested_assets,
        risk_entries=risk_entries,
    )


def build_completion_summaries(
    conn, project_rows: Sequence[Mapping[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Batch helper for GET /api/projects; issues SELECT-only queries."""
    if not project_rows:
        return {}
    project_ids = [str(row["id"]) for row in project_rows]
    status_by_id = {
        str(row["id"]): (
            row["status"].value if hasattr(row["status"], "value") else str(row["status"])
        )
        for row in project_rows
    }

    # 1. Findings + context
    stats = _query_finding_stats(conn, project_ids)
    confirmed_by_id = {pid: item.confirmed_count(None) for pid, item in stats.items()}

    # 2. Latest outcomes (human reviews + recorded goal_outcome) via grouped MAX(version)
    outcome_goal_by_id: dict[str, str | None] = {}
    outcomes = t.investigation_project_outcomes
    try:
        latest_ver = (
            select(
                outcomes.c.project_id.label("project_id"),
                func.max(outcomes.c.version).label("max_version"),
            )
            .where(outcomes.c.project_id.in_(project_ids))
            .group_by(outcomes.c.project_id)
            .subquery()
        )
        for row in conn.execute(
            select(
                outcomes.c.project_id,
                outcomes.c.goal_outcome,
                outcomes.c.finding_reviews_json,
            )
            .join(
                latest_ver,
                (outcomes.c.project_id == latest_ver.c.project_id)
                & (outcomes.c.version == latest_ver.c.max_version),
            )
            .order_by(outcomes.c.project_id, outcomes.c.pk_id.desc())
        ).mappings():
            pid = str(row["project_id"])
            if pid in outcome_goal_by_id:
                continue
            outcome_goal_by_id[pid] = row["goal_outcome"]
            confirmed_by_id[pid] = stats[pid].confirmed_count(row["finding_reviews_json"])
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise

    # 3. Latest completion intents via grouped MAX(pk_id)
    completion_by_id: dict[str, dict[str, Any]] = {}
    intents = t.investigation_intents
    try:
        latest_intent = (
            select(
                intents.c.project_id.label("project_id"),
                func.max(intents.c.pk_id).label("max_pk_id"),
            )
            .where(
                intents.c.project_id.in_(project_ids),
                intents.c.to_fact_id == "goal",
            )
            .group_by(intents.c.project_id)
            .subquery()
        )
        for row in conn.execute(
            select(
                intents.c.project_id,
                intents.c.execution_json,
            ).join(latest_intent, intents.c.pk_id == latest_intent.c.max_pk_id)
        ).mappings():
            pid = str(row["project_id"])
            exec_json = _as_mapping(row["execution_json"])
            if isinstance(exec_json.get("completion"), Mapping):
                completion_by_id[pid] = dict(exec_json["completion"])
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise

    # 4. Asset denominator counts (batch, zero N+1)
    asset_denoms = _query_asset_denominators_batch(conn, project_ids)
    in_scope_by_id = {pid: asset_denoms[pid][0] for pid in project_ids}
    total_assets_by_id = {pid: asset_denoms[pid][1] for pid in project_ids}
    tested_by_id = {pid: asset_denoms[pid][2] for pid in project_ids}

    # 5. Risk coverage ledger entries & gaps (batch latest per project, asset, risk_area)
    risk_entries_by_id: dict[str, int] = {pid: 0 for pid in project_ids}
    gaps_by_id: dict[str, int] = {pid: 0 for pid in project_ids}
    obs = t.investigation_asset_observations
    try:
        latest_risk: dict[tuple[str, str, str], dict[str, Any]] = {}
        for row in conn.execute(
            select(
                obs.c.project_id,
                obs.c.asset_id,
                obs.c.pk_id,
                obs.c.attributes_json,
            )
            .where(
                obs.c.project_id.in_(project_ids),
                obs.c.source_kind == risk_coverage.SOURCE_KIND,
            )
            .order_by(obs.c.pk_id)
        ).mappings():
            attrs = _as_mapping(row["attributes_json"])
            area = str(attrs.get("risk_area") or "unknown")
            latest_risk[(str(row["project_id"]), str(row["asset_id"]), area)] = {
                "outcome": str(attrs.get("outcome") or "unknown"),
                "reason": attrs.get("reason"),
                "gap": attrs.get("gap"),
            }
        for (pid, _, _), entry in latest_risk.items():
            risk_entries_by_id[pid] += 1
            if risk_coverage.entry_gap(entry):
                gaps_by_id[pid] += 1
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise

    result: dict[str, dict[str, Any]] = {}
    for pid in project_ids:
        completion_snap = completion_by_id.get(pid)
        risk_entries = risk_entries_by_id[pid]
        coverage_gaps = gaps_by_id[pid]
        if risk_entries == 0 and isinstance(completion_snap, Mapping):
            snap_rc = completion_snap.get("risk_coverage")
            if isinstance(snap_rc, Mapping):
                risk_entries = int(snap_rc.get("entries", 0) or 0)
                coverage_gaps = int(snap_rc.get("gaps", 0) or 0)

        raw_outcome: str | None = None
        if isinstance(completion_snap, Mapping) and completion_snap.get("outcome"):
            raw_outcome = str(completion_snap["outcome"])
        elif outcome_goal_by_id.get(pid):
            raw_outcome = outcome_goal_by_id[pid]

        result[pid] = _assemble_summary(
            run_status=status_by_id[pid],
            raw_outcome=raw_outcome,
            reported_count=stats[pid].reported,
            machine_reproduced_count=stats[pid].reproduced,
            human_confirmed_count=confirmed_by_id[pid],
            coverage_gaps=coverage_gaps,
            in_scope_assets=in_scope_by_id[pid],
            total_assets=total_assets_by_id[pid],
            tested_assets=tested_by_id[pid],
            risk_entries=risk_entries,
        )
    return result


def attach_completion_summaries(
    conn, project_rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Enrich visible_projects rows with unified completion_summary."""
    if not project_rows:
        return project_rows
    summaries = build_completion_summaries(conn, project_rows)
    return [
        {**row, "completion_summary": summaries[str(row["id"])]}
        for row in project_rows
    ]


# -- Offline Report Evidence Cards (P1-G2) -----------------------------------


def _redact_text_headers(text: str) -> str:
    """Mask credential header lines inside free-form evidence text."""
    if not text:
        return text
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        ending = (
            "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
        )
        body = line[: len(line) - len(ending)] if ending else line
        match = _SENSITIVE_HEADER_LINE_RE.match(body)
        if not match:
            out.append(line)
            continue
        name = match.group("name")
        value = match.group("value").strip()
        lowered = name.lower()
        if lowered == "cookie":
            out.append(f"{name}: {traffic._redact_cookie_pairs(value)}{ending}")
        elif lowered == "set-cookie":
            out.append(f"{name}: {traffic._redact_set_cookie(value)}{ending}")
        elif lowered in _SCHEME_AUTH_HEADERS:
            scheme, has_space, _ = value.partition(" ")
            masked = (
                f"{scheme} {traffic.REDACTED_HEADER_VALUE}"
                if has_space and scheme
                else traffic.REDACTED_HEADER_VALUE
            )
            out.append(f"{name}: {masked}{ending}")
        elif lowered in _DIRECT_SECRET_HEADERS:
            out.append(f"{name}: {traffic.REDACTED_HEADER_VALUE}{ending}")
        else:
            out.append(line)
    return "".join(out)


def _bound_text(text: str | None, max_chars: int) -> tuple[str | None, bool]:
    if text is None:
        return None, False
    redacted = _redact_text_headers(text)
    if len(redacted) <= max_chars:
        return redacted, False
    return redacted[:max_chars] + "\n…[已截断]", True


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _finding_evidence_card(conn, project_id: str, ref_id: str) -> dict[str, Any]:
    cleaned = ref_id.strip().lstrip("#")
    if not cleaned.isdigit():
        raise LookupError(f"Finding {ref_id!r} not found in project {project_id}")
    finding_id = int(cleaned)
    if finding_id <= 0:
        raise LookupError(f"Finding {ref_id!r} not found in project {project_id}")

    sf = t.security_findings
    fc = t.investigation_finding_context
    row = (
        conn.execute(
            select(sf, fc.c.details_json)
            .outerjoin(
                fc,
                (fc.c.finding_id == sf.c.id)
                & (fc.c.project_id == sf.c.project_id),
            )
            .where(sf.c.project_id == project_id, sf.c.id == finding_id)
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise LookupError(f"Finding #{finding_id} not found in project {project_id}")

    details = _as_mapping(row["details_json"])
    outcome = _query_latest_outcome_row(conn, project_id)
    reviews = _review_statuses(outcome["finding_reviews_json"] if outcome is not None else None)
    missing_reasons: list[str] = []

    def add_missing(reason: str) -> None:
        if reason and reason not in missing_reasons:
            missing_reasons.append(reason)

    # Linked assets
    fa = t.investigation_finding_assets
    asset_ids = [
        str(aid)
        for aid in conn.execute(
            select(fa.c.asset_id)
            .where(fa.c.project_id == project_id, fa.c.finding_id == finding_id)
            .order_by(fa.c.pk_id)
        ).scalars()
    ]

    # Linked facts
    ff = t.investigation_finding_facts
    facts_tbl = t.investigation_facts
    fact_links = list(
        conn.execute(
            select(
                ff.c.fact_id,
                facts_tbl.c.id.label("existing_id"),
                facts_tbl.c.claim,
                facts_tbl.c.evidence,
                facts_tbl.c.withdrawn_at,
                facts_tbl.c.withdrawn_reason,
            )
            .outerjoin(
                facts_tbl,
                (facts_tbl.c.project_id == ff.c.project_id)
                & (facts_tbl.c.id == ff.c.fact_id),
            )
            .where(ff.c.project_id == project_id, ff.c.finding_id == finding_id)
            .order_by(ff.c.pk_id)
        ).mappings()
    )
    fact_items: list[dict[str, Any]] = []
    for link in fact_links:
        if link["existing_id"] is None:
            reason = f"关联事实 {link['fact_id']} 记录缺失"
            add_missing(reason)
            fact_items.append(
                {
                    "fact_id": link["fact_id"],
                    "claim": None,
                    "evidence": None,
                    "withdrawn": False,
                    "withdrawn_reason": None,
                    "truncated": False,
                    "missing_reason": reason,
                }
            )
            continue
        evidence_text, ev_truncated = _bound_text(
            link["evidence"], LINKED_FACT_EVIDENCE_MAX_CHARS
        )
        ev_missing = None if (link["evidence"] or "").strip() else "事实缺少证据正文"
        if ev_missing:
            add_missing(f"{link['fact_id']}：{ev_missing}")
        fact_items.append(
            {
                "fact_id": link["fact_id"],
                "claim": link["claim"],
                "evidence": evidence_text,
                "withdrawn": link["withdrawn_at"] is not None,
                "withdrawn_reason": link["withdrawn_reason"],
                "truncated": ev_truncated,
                "missing_reason": ev_missing,
            }
        )
    if not fact_items:
        add_missing("未关联支撑事实")

    # Bound immutable traffic snapshots (strictly project-scoped, headers redacted)
    traffic_snapshots: list[dict[str, Any]] = []
    for snap in traffic_evidence.rows(conn, project_id, finding_id):
        req_head = traffic.redact_head(snap["request_head"] or "")
        resp_head = traffic.redact_head(snap["response_head"] or "")
        note = snap["evidence_note"] or ""
        incomplete_note = "[快照不完整" in note
        req_preview: str | None = None
        resp_preview: str | None = None
        req_truncated = False
        resp_truncated = False
        snap_missing: str | None = None
        try:
            req_body = traffic_evidence.body(
                project_id, snap["request_sha256"], snap["request_bytes"]
            )
            req_preview, req_shown = traffic.render(
                snap["request_head"] or "",
                req_body,
                len(req_body),
                traffic.PREVIEW["request"],
            )
            req_truncated = req_shown < len(req_body)

            resp_body = traffic_evidence.body(
                project_id, snap["response_sha256"], snap["response_bytes"]
            )
            resp_preview, resp_shown = traffic.render(
                snap["response_head"] or "",
                resp_body,
                len(resp_body),
                traffic.PREVIEW["response"],
            )
            resp_truncated = resp_shown < len(resp_body)
        except repo.SolvingConflict as exc:
            snap_missing = str(exc)
            req_preview = req_head
            resp_preview = resp_head
            add_missing(f"流量 {snap['traffic_id']}：{snap_missing}")

        snap_truncated = bool(req_truncated or resp_truncated or incomplete_note)
        traffic_snapshots.append(
            {
                "position": int(snap["position"]),
                "traffic_id": snap["traffic_id"],
                "role": snap["evidence_role"],
                "note": note,
                "method": snap["http_method"],
                "url": snap["url"],
                "status": int(snap["http_status"]),
                "content_type": snap["content_type"] or "",
                "captured_at": snap["captured_at"],
                "request_head": req_head,
                "response_head": resp_head,
                "request_preview": req_preview,
                "response_preview": resp_preview,
                "request_truncated": req_truncated,
                "response_truncated": resp_truncated,
                "truncated": snap_truncated,
                "missing_reason": snap_missing,
            }
        )
    if not traffic_snapshots:
        add_missing("未绑定录制流量证据快照")

    card_truncated = any(s["truncated"] for s in traffic_snapshots) or any(
        f["truncated"] for f in fact_items
    )
    verification_status = row["verification_status"] or "not_assessed"

    return {
        "kind": "finding",
        "id": str(finding_id),
        "finding_id": finding_id,
        "project_id": project_id,
        "title": row["title"],
        "severity": row["severity"],
        "threat_class": row["threat_class"],
        "cwe_ids": list(row["cwe_ids_json"] or []),
        "poe_level": int(row["poe_level"] or 0),
        "verification_status": verification_status,
        "machine_reproduced": bool(
            verification_status == "verified"
            or details.get("machine_reproduced") is True
        ),
        "human_review_status": reviews.get(finding_id, _human_review_status(details)),
        "verification_note": details.get("verification_note"),
        "risk_summary": row["risk_summary"],
        "location": details.get("location"),
        "mechanism": details.get("mechanism"),
        "asset_ids": asset_ids,
        "facts": fact_items,
        "traffic_snapshots": traffic_snapshots,
        "truncated": card_truncated,
        "missing_reason": "；".join(missing_reasons) if missing_reasons else None,
        "missing_reasons": missing_reasons,
        "source_target": {
            "view": "findings",
            "path": f"/projects/{project_id}/findings?finding={finding_id}",
            "finding_id": finding_id,
        },
    }


def _fact_evidence_card(conn, project_id: str, ref_id: str) -> dict[str, Any]:
    fact_id = ref_id.strip()
    if not fact_id:
        raise LookupError(f"Fact {ref_id!r} not found in project {project_id}")

    facts_tbl = t.investigation_facts
    row = (
        conn.execute(
            select(facts_tbl).where(
                facts_tbl.c.project_id == project_id,
                facts_tbl.c.id == fact_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise LookupError(f"Fact {fact_id!r} not found in project {project_id}")

    fa = t.investigation_fact_assets
    asset_ids = [
        str(aid)
        for aid in conn.execute(
            select(fa.c.asset_id)
            .where(fa.c.project_id == project_id, fa.c.fact_id == fact_id)
            .order_by(fa.c.pk_id)
        ).scalars()
    ]

    ff = t.investigation_finding_facts
    linked_finding_ids = [
        int(fid)
        for fid in conn.execute(
            select(ff.c.finding_id)
            .where(ff.c.project_id == project_id, ff.c.fact_id == fact_id)
            .order_by(ff.c.finding_id)
        ).scalars()
    ]

    evidence_text, truncated = _bound_text(row["evidence"], FACT_EVIDENCE_MAX_CHARS)
    missing_reasons: list[str] = []
    if not (row["evidence"] or "").strip():
        missing_reasons.append("该事实未记录原始证据文本")

    artifacts = list(row["artifacts_json"] or []) if isinstance(
        row["artifacts_json"], list
    ) else ([] if row["artifacts_json"] is None else [row["artifacts_json"]])

    return {
        "kind": "fact",
        "id": fact_id,
        "fact_id": fact_id,
        "project_id": project_id,
        "claim": row["claim"],
        "evidence": evidence_text,
        "withdrawn": row["withdrawn_at"] is not None,
        "withdrawn_at": _iso(row["withdrawn_at"]),
        "withdrawn_reason": row["withdrawn_reason"],
        "asset_ids": asset_ids,
        "linked_finding_ids": linked_finding_ids,
        "artifacts": artifacts,
        "created_at": _iso(row["created_at"]),
        "truncated": truncated,
        "missing_reason": "；".join(missing_reasons) if missing_reasons else None,
        "missing_reasons": missing_reasons,
        "source_target": {
            "view": "investigation",
            "path": f"/projects/{project_id}/investigation?node={fact_id}",
            "node_id": fact_id,
        },
    }


def build_evidence_card(
    conn,
    project_id: str,
    *,
    kind: Literal["finding", "fact"],
    ref_id: str,
) -> dict[str, Any]:
    """Offline, strictly project-scoped evidence card for a Finding or Fact."""
    get_project(conn, project_id)
    if kind == "finding":
        return _finding_evidence_card(conn, project_id, ref_id)
    if kind == "fact":
        return _fact_evidence_card(conn, project_id, ref_id)
    raise ValueError(f"unsupported evidence card kind: {kind!r}")
