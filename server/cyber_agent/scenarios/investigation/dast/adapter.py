"""Arbitrary-entry black-box DAST binding of the shared investigation loop."""

import logging
import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, TypeAdapter, ValidationError
from sqlalchemy import func, insert, or_, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, StateConflict
from cyber_agent.core.model_settings import stage_models
from cyber_agent.core.projects.models import ProjectStatus, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import (
    browser_policy,
    login_availability,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import queries, risk_coverage, seed
from cyber_agent.scenarios.investigation.assets.coverage import covered_assets
from cyber_agent.scenarios.investigation.assets.identity import host_name
from cyber_agent.scenarios.investigation.binding import InvestigationBinding
from cyber_agent.scenarios.investigation.convergence import preview
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject
from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.prompting import (
    load_prompt,
    render_prompt,
)
from cyber_agent.scenarios.investigation.results import (
    RESULT_MODELS,
    CompleteGoalArguments,
    LedgerFinishIntentArguments,
)
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

LOG = logging.getLogger(__name__)
PACKAGE = "cyber_agent.scenarios.investigation.dast"


_COVERAGE_ASSET_KINDS = ("web_origin", "endpoint")


class Tier0BaselineRequestInput(StrictModel):
    url: str = Field(min_length=1, max_length=2048)
    method: str = Field(default="GET", min_length=1, max_length=16)
    headers: dict[str, str] = Field(default_factory=dict)
    baseline_status: int = Field(default=200, ge=100, le=599)
    baseline_body: str = Field(default="", max_length=65536)
    target_identifiers: list[str] = Field(default_factory=list, max_length=32)
    endpoint_id: str | None = Field(default=None, max_length=128)
    traffic_id: str | None = Field(default=None, max_length=128)
    asset_id: str | None = Field(default=None, max_length=128)


class Tier0PrescreenArguments(StrictModel):
    mode: Literal["liveness", "idor_diff"] = "liveness"
    endpoints: list[str] = Field(default_factory=list, max_length=200)
    baseline_requests: list[Tier0BaselineRequestInput] = Field(
        default_factory=list, max_length=100
    )
    method: Literal["GET", "HEAD"] = "GET"
    read_only_post_whitelist: list[str] = Field(default_factory=list, max_length=32)
    max_rps: float = Field(default=5.0, gt=0.0, le=50.0)
    timeout_seconds: float = Field(default=5.0, gt=0.1, le=30.0)
    dead_cluster_threshold: int = Field(default=3, ge=1, le=20)
    min_suspicion_score: float = Field(default=0.5, ge=0.0, le=1.0)


TIER0_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "run_tier0_prescreen",
        "description": (
            "Run deterministic zero-LLM Tier-0 HTTP pre-screening within project scope: "
            "mode='liveness' probes candidate endpoints in batch with dead-upstream clustering; "
            "mode='idor_diff' performs read-only multi-identity IDOR differential pre-screening "
            "with soft-deny filtering and account-degradation circuit breaking."
        ),
        "input_schema": Tier0PrescreenArguments.model_json_schema(),
    }
]


def _safe_remove_project_dir(root: Path, project_id: str) -> None:
    """Safely delete ``<root>/<project_id>``, handling read-only artifact files."""
    if (
        not project_id
        or "/" in project_id
        or "\\" in project_id
        or project_id in {".", ".."}
        or Path(project_id).name != project_id
    ):
        return
    try:
        resolved_root = root.resolve()
        target = (resolved_root / project_id).resolve()
        if target.parent != resolved_root or target.is_symlink() or not target.is_dir():
            return

        def _handle_readonly(func, path, _exc_info):
            try:
                os.chmod(path, 0o700)
                func(path)
            except OSError:
                pass

        shutil.rmtree(target, onerror=_handle_readonly)
    except OSError as exc:
        LOG.warning("failed removing project directory %s/%s: %s", root, project_id, exc)


def _sqlite_max_rowids(index_path: Path) -> tuple[int, int]:
    """Read (max_rowid, max_2xx_rowid) from a project's traffic SQLite outside MySQL tx."""
    conn = sqlite3.connect(index_path, timeout=5)
    try:
        conn.execute("PRAGMA query_only=ON")
        with closing(conn):
            max_all = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM exchanges").fetchone()
            max_2xx = conn.execute(
                "SELECT COALESCE(MAX(rowid), 0) FROM exchanges WHERE status >= 200 AND status < 300"
            ).fetchone()
            return int(max_all[0] if max_all else 0), int(max_2xx[0] if max_2xx else 0)
    except sqlite3.Error as exc:
        LOG.warning("failed reading traffic SQLite watermark %s: %s", index_path, exc)
        return 0, 0


def _project_stack_hints(
    conn, project_id: str, state: dict[str, Any] | None = None
) -> tuple[list[str], str | None, str | None]:
    """Extract observed technologies, WAF type, and auth architecture for playbook matching."""
    techs: list[str] = []
    seen: set[str] = set()
    waf_type: str | None = None
    auth_arch: str | None = None

    def _add_tech(val: Any) -> None:
        if isinstance(val, str):
            for part in val.split(","):
                cleaned = part.strip()
                if cleaned and cleaned.lower() not in seen and len(techs) < 32:
                    seen.add(cleaned.lower())
                    techs.append(cleaned)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _add_tech(item)

    if isinstance(state, dict):
        _add_tech(state.get("technologies"))
        if isinstance(state.get("waf_type"), str) and state["waf_type"].strip():
            waf_type = state["waf_type"].strip()
        if isinstance(state.get("auth_arch"), str) and state["auth_arch"].strip():
            auth_arch = state["auth_arch"].strip()

    if not repo._is_db_conn(conn):
        return techs, waf_type, auth_arch

    try:
        obs_rows = conn.execute(
            select(t.investigation_asset_observations.c.attributes_json)
            .where(t.investigation_asset_observations.c.project_id == project_id)
            .order_by(t.investigation_asset_observations.c.pk_id.desc())
            .limit(100)
        ).scalars()
        for attrs in obs_rows:
            if not isinstance(attrs, dict):
                continue
            for key in (
                "technologies",
                "tech_stack",
                "stack",
                "framework",
                "frameworks",
                "server",
                "powered_by",
                "x_powered_by",
                "product",
            ):
                if key in attrs:
                    _add_tech(attrs[key])
            if waf_type is None:
                raw_waf = attrs.get("waf_type") or attrs.get("waf")
                if isinstance(raw_waf, str) and raw_waf.strip():
                    waf_type = raw_waf.strip()
            if auth_arch is None:
                raw_auth = attrs.get("auth_arch") or attrs.get("auth_type")
                if isinstance(raw_auth, str) and raw_auth.strip():
                    auth_arch = raw_auth.strip()
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise

    try:
        asset_rows = (
            conn.execute(
                select(
                    t.investigation_assets.c.kind,
                    t.investigation_assets.c.label,
                    t.investigation_assets.c.identity_json,
                )
                .join(
                    t.investigation_project_assets,
                    t.investigation_project_assets.c.asset_id
                    == t.investigation_assets.c.id,
                )
                .where(
                    t.investigation_project_assets.c.project_id == project_id,
                    t.investigation_project_assets.c.scope_status == "in_scope",
                )
                .limit(100)
            )
            .mappings()
            .all()
        )
        for row in asset_rows:
            if row["kind"] == "technology":
                _add_tech(row["label"])
            ident = row.get("identity_json")
            if isinstance(ident, dict):
                _add_tech(ident.get("product"))
                _add_tech(ident.get("service"))
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise

    return techs, waf_type, auth_arch


def _section(name, **values):
    return "\n\n" + render_prompt(load_prompt(name, PACKAGE).rstrip(), values)


def _standalone_service_condition(A, M):
    origin_a = A.alias("service_origin_asset")
    origin_m = M.alias("service_origin_member")
    has_web_origin = (
        select(origin_m.c.pk_id)
        .select_from(origin_m.join(origin_a, origin_a.c.id == origin_m.c.asset_id))
        .where(
            origin_m.c.project_id == M.c.project_id,
            origin_a.c.kind == "web_origin",
            origin_a.c.identity_json["host"].as_string()
            == A.c.identity_json["host"].as_string(),
            origin_a.c.identity_json["port"].as_string()
            == A.c.identity_json["port"].as_string(),
        )
        .exists()
    )
    return (
        (A.c.kind == "service")
        & M.c.role.in_(("observed", "material"))
        & ~((A.c.identity_json["transport"].as_string() == "tcp") & has_web_origin)
    )


def _target_asset_condition(A, M):
    return or_(
        A.c.kind.in_(_COVERAGE_ASSET_KINDS),
        _standalone_service_condition(A, M),
    )


def untested_target_assets(conn, project_id):
    """In-scope target assets lacking a test Fact or backed coverage entry."""
    A, M = queries.A, queries.M
    rows = conn.execute(
        select(A.c.id, A.c.kind, A.c.label)
        .join(M, M.c.asset_id == A.c.id)
        .where(
            M.c.project_id == project_id,
            M.c.scope_status == "in_scope",
            M.c.role.notin_(("imported", "passive")),
            _target_asset_condition(A, M),
            A.c.id.not_in(covered_assets(project_id)),
        )
    ).mappings()
    return [
        f'{row["kind"]} {(row["label"] or "")[:80]} ({row["id"]})' for row in rows
    ]


def in_scope_target_count(conn, project_id):
    """In-scope, non-imported/non-passive target assets: the denominator of the coverage gate."""
    A, M = queries.A, queries.M
    return conn.execute(
        select(func.count())
        .select_from(A.join(M, M.c.asset_id == A.c.id))
        .where(
            M.c.project_id == project_id,
            M.c.scope_status == "in_scope",
            M.c.role.notin_(("imported", "passive")),
            _target_asset_condition(A, M),
        )
    ).scalar_one()


def finding_floor_required():
    """Opt-in: keep the 1 critical + 3 high floor as a hard completion gate."""
    value = (os.getenv("CYBER_AGENT_DAST_FINDING_FLOOR_REQUIRED") or "").strip()
    return value.lower() in {"1", "true", "yes", "on"}


def _new_in_scope_target_assets_gap(conn, project_id, goal_id, since, window):
    from cyber_agent.scenarios.investigation.assets.coverage import excluded_assets

    A, M = queries.A, queries.M
    excluded = excluded_assets(project_id).subquery()
    new_assets = conn.execute(
        select(func.count())
        .select_from(M)
        .join(A, A.c.id == M.c.asset_id)
        .where(
            M.c.project_id == project_id,
            M.c.scope_status == "in_scope",
            M.c.role.notin_(("imported", "passive")),
            _target_asset_condition(A, M),
            A.c.id.not_in(select(excluded.c.asset_id)),
            M.c.first_seen_at >= since,
        )
    ).scalar_one()
    if new_assets:
        return (
            f"{new_assets} in-scope target asset(s) first seen during the last "
            f"{window} Steps"
        )
    return None


def _unexplored_dast_surfaces(conn, project_id, goal_id):
    try:
        untested = untested_target_assets(conn, project_id)
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise
        return []
    if untested:
        return [f"{len(untested)} untested in-scope target asset(s): {preview(untested, 5)}"]
    return []


def saturation_gaps(conn, project_id, goal_id, window):
    """Why exploration has not converged yet; empty means it has."""
    from cyber_agent.scenarios.investigation.convergence import (
        saturation_gaps as shared_saturation_gaps,
    )

    return shared_saturation_gaps(
        conn,
        project_id,
        goal_id,
        window,
        extra_checks=(_new_in_scope_target_assets_gap,),
        extra_unexplored=_unexplored_dast_surfaces,
    )


def shared_realm():
    return (os.getenv("CYBER_AGENT_DAST_ASSET_REALM") or "").strip() or "dast-shared"


class DastBinding(InvestigationBinding):
    prompt_package = PACKAGE
    env_prefix = "DAST"
    # Plain DAST worker runtime profile in the shipped Dispatcher configs.
    default_runtime_profile = "dast-local"
    approval_default = "dast"
    timeout_env = "CYBER_AGENT_DAST_TIMEOUT_SECONDS"

    project_type = ProjectType.DAST
    result_models = {
        **RESULT_MODELS,
        # A Step may finish on the ledger entries it owns.
        "finish_intent": LedgerFinishIntentArguments,
        "complete_goal": CompleteGoalArguments,
    }

    def report_finding_model(self):
        from cyber_agent.scenarios.investigation import traffic
        from cyber_agent.scenarios.investigation.findings import (
            DastReportFinding,
            TrafficReportFinding,
        )

        return TrafficReportFinding if traffic.root() else DastReportFinding

    @classmethod
    def from_environment(cls, config):
        return cls(cls.configured_approval(), runtime_config=config,
            browser_runtime_profile=os.getenv("CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE") or None)

    def deletion_cleanup(self, conn, project):
        from cyber_agent.scenarios.investigation import (
            harness_kit,
            static_harvester,
            traffic,
            traffic_evidence,
        )
        from cyber_agent.scenarios.investigation.dast.materials import (
            discard,
            token_from_url,
        )

        if conn is not None:
            from cyber_agent.scenarios.investigation.dast import accounts
            for account in ("A", "B"):
                accounts.remove(conn, project.id, account)
        _, state = repo.scope(conn, project.id)
        token = token_from_url(state["workspace_url"])
        harnesses_dir = harness_kit.harnesses_root()
        static_dir = static_harvester.default_artifact_root()

        def cleanup():
            if token:
                discard(token)
            traffic.remove_project(project.id)
            traffic_evidence.remove_project(project.id)
            _safe_remove_project_dir(harnesses_dir, project.id)
            _safe_remove_project_dir(static_dir, project.id)

        return cleanup

    def __init__(self, approval_profile=None, *, runtime_config=None, browser_runtime_profile=None):
        super().__init__()
        self.runtime_config = runtime_config
        self.browser_runtime_profile = browser_runtime_profile
        self.approval_profile = (
            TypeAdapter(str).validate_python(approval_profile)
            if approval_profile is not None
            else None
        )

    def run_options(self, conn, project, state, kind, intent):
        return {"runtime": browser_policy.pinned_runtime(project.id, state)}

    def runtime_extras(self, conn, project, state, kind):
        # Operator-published identities, plus optional roadmap telemetry/primitives/playbooks.
        from cyber_agent.scenarios.investigation import runtime_telemetry
        from cyber_agent.scenarios.investigation.fgs.kinds import EXECUTE

        if kind == EXECUTE:
            try:
                gw_telemetry = runtime_telemetry.read_gateway_telemetry(project.id)
                if gw_telemetry and gw_telemetry.get("high_block_prefixes"):
                    return {
                        "gateway_telemetry": {
                            "high_block_prefixes": gw_telemetry["high_block_prefixes"][:8],
                        }
                    }
            except Exception as exc:
                LOG.warning("failed reading gateway telemetry for %s: %s", project.id, exc)
            return {}
        if kind != DECIDE or conn is None:
            return {}
        from cyber_agent.scenarios.investigation import (
            hypotheses,
            passive_ingestion,
            playbook_memory,
            primitives,
        )
        from cyber_agent.scenarios.investigation.dast import identities

        extras = {}
        summary = identities.summary(conn, project.id)
        if summary:
            extras["published_identities"] = summary
        flags = repo._resolve_flags(conn, project.id, project=project, state=state)
        can_query = repo._is_db_conn(conn)
        if can_query and flags.get("passive_ingestion"):
            try:
                overview = passive_ingestion.passive_overview(conn, project.id, limit=15)
                if overview and (overview.get("endpoints") or overview.get("signals")):
                    extras["passive_overview"] = overview
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise
        if can_query and flags.get("primitive_graph"):
            try:
                active_primitives = primitives.list_primitives(conn, project.id)
                if active_primitives:
                    extras["active_primitives"] = active_primitives[:30]
                    if flags.get("chain_matcher"):
                        matcher = (
                            getattr(primitives, "match_chain_opportunities", None)
                            or primitives.match_chains_for_project
                        )
                        opps = matcher(conn, project.id)
                        serialized = [
                            opp.to_dict() if hasattr(opp, "to_dict") else opp
                            for opp in (opps or ())
                        ]
                        if serialized:
                            extras["chain_opportunities"] = serialized[:16]
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise
        if can_query and flags.get("hypothesis_tree") and state.get("active_goal_id"):
            try:
                tree = hypotheses.hypothesis_tree_view(
                    conn, project.id, state["active_goal_id"]
                )
                if tree and (tree.get("counts", {}).get("total") or tree.get("total")):
                    extras["hypothesis_tree"] = tree
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise
        if can_query and flags.get("playbook_memory"):
            try:
                techs, waf_type, auth_arch = _project_stack_hints(
                    conn, project.id, state=state
                )
                if techs or waf_type or auth_arch:
                    namespace = getattr(project, "namespace", None) or "default"
                    matched = playbook_memory.match_playbooks(
                        conn,
                        namespace,
                        technologies=techs,
                        waf_type=waf_type,
                        auth_arch=auth_arch,
                        flags=flags,
                        limit=8,
                    )
                    if matched:
                        extras["matched_playbooks"] = matched
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise
        try:
            gw_telemetry = runtime_telemetry.read_gateway_telemetry(project.id)
            if gw_telemetry and gw_telemetry.get("high_block_prefixes"):
                extras["gateway_telemetry"] = gw_telemetry
        except Exception as exc:
            LOG.warning("failed reading gateway telemetry for %s: %s", project.id, exc)
        return extras

    def live_tool_specs(self, kind, *, executor_role=None):
        from cyber_agent.scenarios.investigation import (
            harness_kit,
            hypotheses,
            oob_service,
            primitives,
            traffic,
            traffic_evidence,
        )
        from cyber_agent.scenarios.investigation.dast.project_browser import (
            live_tool_specs,
        )

        specs = [
            *live_tool_specs(kind),
            *traffic.live_tool_specs(kind),
            *traffic_evidence.live_tool_specs(kind),
        ]
        if executor_role != "skeptic_verifier":
            specs.extend(primitives.PRIMITIVE_TOOL_SPECS)
            specs.extend(hypotheses.HYPOTHESIS_TOOL_SPECS)
        if kind != DECIDE:
            specs.extend(harness_kit.HARNESS_TOOL_SPECS)
            specs.extend(oob_service.OOB_TOOL_SPECS)
            specs.extend(TIER0_TOOL_SPECS)
        return specs

    def handle_live_tool(self, conn, project, run, invocation, scenario):
        from cyber_agent.scenarios.investigation import (
            capability_flags,
            harness_kit,
            hypotheses,
            oob_service,
            primitives,
            tier0_engine,
            traffic,
            traffic_evidence,
        )
        from cyber_agent.scenarios.investigation.assets import (
            intercept as asset_intercept,
        )
        from cyber_agent.scenarios.investigation.assets import (
            scope as asset_scope,
        )
        from cyber_agent.scenarios.investigation.dast.project_browser import (
            handle_live_tool,
        )

        tool_name = invocation.tool_name
        if tool_name == "bind_finding_traffic":
            project.require_capability("findings")
            return traffic_evidence.bind_existing(
                conn, project, run, invocation.arguments
            )
        handled = traffic.handle_live_tool(project, invocation)
        if handled is not None:
            return handled
        if tool_name in {"register_project_harness", "list_project_harnesses"}:
            return harness_kit.handle_harness_tool(conn, project, invocation)
        if tool_name in {"allocate_oob_token", "poll_oob_interactions"}:
            flags = capability_flags.load(conn, project) if conn is not None else None
            return oob_service.handle_oob_tool(
                conn,
                project.id,
                tool_name,
                invocation.arguments,
                step_id=getattr(run, "work_ref", None),
                run_id=getattr(run, "run_id", None),
                flags=flags,
            )
        if tool_name == "run_tier0_prescreen":
            flags = repo._resolve_flags(conn, project.id, project=project)
            if not capability_flags.is_enabled(
                flags,
                "tier0_diff",
                project_capabilities=getattr(project, "capabilities", None),
            ):
                raise StateConflict("tier0_diff capability is disabled for this project")
            payload = invocation.arguments if isinstance(invocation.arguments, dict) else {}
            try:
                args = Tier0PrescreenArguments.model_validate(payload)
            except ValidationError as exc:
                raise InvalidInput(f"invalid run_tier0_prescreen arguments: {exc}") from exc
            declarations = asset_scope.load_declarations(conn, project.id)
            try:
                intercept_rules = asset_intercept.load_rules(conn)
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise
                intercept_rules = None

            def _scope_check(url: str) -> bool:
                if not tier0_engine.is_url_in_scope(url, declarations):
                    return False
                host = urlsplit(url).hostname
                if not host:
                    return False
                return asset_intercept.evaluate_host(host, intercept_rules) != "block"

            limiter = tier0_engine.RateLimiter(
                global_rate=args.max_rps, per_host_rate=args.max_rps
            )
            proxy = (
                os.getenv("CYBER_AGENT_EGRESS_PROXY")
                or os.getenv("HTTP_PROXY")
                or None
            )
            if args.mode == "liveness":
                if not args.endpoints:
                    raise InvalidInput(
                        "run_tier0_prescreen mode='liveness' requires at least one endpoint URL"
                    )
                report = tier0_engine.batch_liveness_probe(
                    args.endpoints,
                    scope_declarations=_scope_check,
                    rate_limiter=limiter,
                    dead_cluster_threshold=args.dead_cluster_threshold,
                    proxy=proxy,
                    timeout=args.timeout_seconds,
                    method=args.method,
                )
                return {
                    "mode": "liveness",
                    "probed_count": report.probed_count,
                    "skipped_cluster_count": report.skipped_cluster_count,
                    "skipped_out_of_scope_count": report.skipped_out_of_scope_count,
                    "dead_clusters": [
                        {
                            "cluster_key": info.cluster_key,
                            "origin": info.origin,
                            "prefix": info.prefix,
                            "status_code": info.status_code,
                            "error": info.error,
                            "hit_count": info.hit_count,
                        }
                        for info in report.dead_clusters.values()
                    ],
                    "results": report.observations(),
                }
            if not args.baseline_requests:
                raise InvalidInput(
                    "run_tier0_prescreen mode='idor_diff' requires at least one baseline_request"
                )
            idor_report = tier0_engine.idor_differential_prescreen(
                [item.model_dump() for item in args.baseline_requests],
                scope_declarations=_scope_check,
                rate_limiter=limiter,
                read_only_post_whitelist=args.read_only_post_whitelist,
                min_suspicion_score=args.min_suspicion_score,
                proxy=proxy,
                timeout=args.timeout_seconds,
            )
            return {
                "mode": "idor_diff",
                "probed_count": idor_report.probed_count,
                "circuit_open": idor_report.circuit_open,
                "circuit_reason": idor_report.circuit_reason,
                "degraded_account": idor_report.degraded_account,
                "candidates": [
                    {
                        "url": c.url,
                        "method": c.method,
                        "replay_identity": c.replay_identity,
                        "baseline_status": c.baseline_status,
                        "replay_status": c.replay_status,
                        "json_key_jaccard": c.json_key_jaccard,
                        "length_ratio": c.length_ratio,
                        "matched_identifiers": list(c.matched_identifiers),
                        "suspicion_score": c.suspicion_score,
                        "reason": c.reason,
                        "endpoint_id": c.endpoint_id,
                        "traffic_id": c.traffic_id,
                        "asset_id": c.asset_id,
                    }
                    for c in idor_report.candidates
                ],
                "outcomes": [
                    {
                        "url": o.url,
                        "method": o.method,
                        "status": o.status,
                        "detail": o.detail,
                        "candidates_found": o.candidates_found,
                    }
                    for o in idor_report.outcomes
                ],
            }
        if tool_name in {"record_primitive", "list_primitives", "update_primitive"}:
            if (getattr(run, "context", None) or {}).get("executor_role") == "skeptic_verifier":
                raise repo.SolvingConflict(
                    f"tool {tool_name} is disabled under skeptic_verifier zero-history isolation"
                )
            return primitives.handle_primitive_tool(
                conn, project.id, tool_name, invocation.arguments, project=project
            )
        if tool_name in {"upsert_hypothesis", "list_hypotheses"}:
            if (getattr(run, "context", None) or {}).get("executor_role") == "skeptic_verifier":
                raise repo.SolvingConflict(
                    f"tool {tool_name} is disabled under skeptic_verifier zero-history isolation"
                )
            _, state = repo.scope(conn, project.id)
            goal_id = state.get("active_goal_id") or "g001"
            return hypotheses.handle_hypothesis_tool(
                conn,
                project.id,
                goal_id,
                tool_name,
                invocation.arguments,
                project=project,
            )
        return handle_live_tool(conn, project, run, invocation, scenario)


    def create_project(self, conn, project, request):
        body = CreateDastProject.model_validate(request)
        if self.runtime_config is None or not self.browser_runtime_profile:
            raise repo.SolvingConflict(
                "configure a project-browser runtime profile before creating DAST projects"
            )
        runtime = browser_policy.default_runtime(
            project.id,
            self.runtime_config,
            body.workspace_url,
            profile=body.runtime_profile or self.browser_runtime_profile,
        )
        # Fail fast: without model routes reconcile would silently draft nothing
        # and the project would sit ACTIVE with zero Runs.
        for stage in ("reason", "explore"):
            if not stage_models(conn, self.project_type.value, stage):
                raise repo.SolvingConflict(
                    "configure DAST model routes (reason/explore) "
                    "before creating projects"
                )
        # Optional sections load only with data, so empty declarations leave no
        # dangling headings (render_prompt only substitutes tokens, it never trims).
        from cyber_agent.scenarios.investigation.dast.materials import token_from_url

        origin = render_prompt(
            load_prompt("origin.md", PACKAGE),
            {
                "entry_url": body.entry_url,
                "extra_section": _section("scope_note.md", scope_note=body.scope_note)
                if body.scope_note
                else "",
                "account_section": _section(f"account_{body.account_mode}.md"),
                "material_section": _section("material.md")
                if token_from_url(body.workspace_url)
                else "",
            },
        )
        repo.create_project(
            conn,
            project,
            {
                "origin": origin.strip(),
                "goal": load_prompt("goal.md", PACKAGE).strip(),
                "workspace_url": body.workspace_url,
                "prompts": self.prompts(),
                "hints": [{"content": body.hint.strip(), "creator": "user"}]
                if body.hint and body.hint.strip()
                else [],
            },
        )
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == project.id)
            .values(
                asset_realm=shared_realm(),
                runtime_spec_json=runtime.model_dump(mode="json"),
                **login_availability.account_states(body.account_mode),
            )
        )
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=project.id,
                entry_url=body.entry_url,
                entry_host=host_name(urlsplit(body.entry_url).hostname)[1],
            )
        )
        from cyber_agent.scenarios.investigation.dast import accounts

        for account in login_availability.ACCOUNT_MODES[body.account_mode]:
            accounts.seed(conn, project.id, account, body.entry_url)

    # -- Intel seeding (design §4.4) ------------------------------------

    def admission_status(self, conn, project):
        # First advance tick performs intel seeding, then flips to ACTIVE.
        return ProjectStatus.INITIALIZING

    def advance_project(self, scenario, project):
        if project.status is ProjectStatus.INITIALIZING:
            seed.seed_once(scenario, project)
            return
        if project.status is ProjectStatus.ACTIVE:
            seed.auto_dns_links(scenario, project)
            self._advance_passive_pipelines(scenario, project)

    def _advance_passive_pipelines(self, scenario, project):
        from cyber_agent.scenarios.investigation import (
            capability_flags,
            passive_ingestion,
            static_harvester,
            traffic,
        )

        traffic_root = traffic.root()
        database = getattr(scenario, "database", None)
        if traffic_root is None or database is None:
            return
        index_path = Path(traffic_root) / project.id / "index.sqlite"
        if not index_path.is_file():
            return

        # Step 1: Read capability flags & watermarks in a short read-only connection.
        try:
            with database.connection() as conn:
                flags = capability_flags.load(conn, project)
                row = (
                    conn.execute(
                        select(
                            t.investigation_projects.c.passive_traffic_rowid,
                            t.investigation_projects.c.static_harvester_rowid,
                        ).where(t.investigation_projects.c.project_id == project.id)
                    )
                    .mappings()
                    .one_or_none()
                )
        except Exception as exc:
            LOG.warning(
                "passive pipeline watermark load failed for project %s: %s",
                project.id,
                exc,
                exc_info=True,
            )
            return

        if row is None:
            return
        passive_rowid = int(row.get("passive_traffic_rowid") or 0)
        static_rowid = int(row.get("static_harvester_rowid") or 0)
        run_passive = bool(flags.get("passive_ingestion"))
        run_static = bool(flags.get("static_harvester"))
        if not run_passive and not run_static:
            return

        # Step 2: Do SQLite/disk inspection OUTSIDE any MySQL write transaction.
        read_passive_fn = getattr(passive_ingestion, "read_pending_traffic", None)
        commit_passive_fn = getattr(passive_ingestion, "commit_ingested_traffic", None)
        read_static_fn = getattr(static_harvester, "read_pending_static_exchanges", None)
        commit_static_fn = getattr(static_harvester, "commit_harvested_artifacts", None)

        pending_passive = None
        pending_static = None
        max_all_rowid = 0
        max_2xx_rowid = 0

        if not (read_passive_fn and commit_passive_fn) or not (read_static_fn and commit_static_fn):
            max_all_rowid, max_2xx_rowid = _sqlite_max_rowids(index_path)

        if run_passive and read_passive_fn and commit_passive_fn:
            try:
                pending_passive = read_passive_fn(
                    project.id, start_rowid=passive_rowid, traffic_root=traffic_root
                )
            except Exception as exc:
                LOG.warning(
                    "passive traffic read failed for project %s: %s",
                    project.id,
                    exc,
                    exc_info=True,
                )
                run_passive = False
        elif run_passive and max_all_rowid <= passive_rowid:
            run_passive = False

        if run_static and read_static_fn and commit_static_fn:
            try:
                pending_static = read_static_fn(
                    project.id, start_rowid=static_rowid, traffic_root=traffic_root
                )
            except Exception as exc:
                LOG.warning(
                    "static harvester read failed for project %s: %s",
                    project.id,
                    exc,
                    exc_info=True,
                )
                run_static = False
        elif run_static and max_2xx_rowid <= static_rowid:
            run_static = False

        # Step 3: Commit in short DB transaction(s) only when new work exists.
        if run_passive:
            try:
                with database.transaction() as conn:
                    if pending_passive is not None and commit_passive_fn:
                        commit_passive_fn(
                            conn, project.id, pending_passive, flags=flags
                        )
                    else:
                        passive_ingestion.ingest_project_traffic(
                            conn,
                            project.id,
                            traffic_root=traffic_root,
                            flags=flags,
                        )
            except Exception as exc:
                LOG.warning(
                    "passive ingestion commit failed for project %s: %s",
                    project.id,
                    exc,
                    exc_info=True,
                )

        if run_static:
            try:
                with database.transaction() as conn:
                    if pending_static is not None and commit_static_fn:
                        commit_static_fn(
                            conn, project.id, pending_static, flags=flags
                        )
                    else:
                        static_harvester.harvest_from_traffic(
                            conn,
                            project.id,
                            traffic_root=traffic_root,
                            flags=flags,
                        )
                        if max_2xx_rowid > static_rowid:
                            conn.execute(
                                update(t.investigation_projects)
                                .where(
                                    t.investigation_projects.c.project_id == project.id
                                )
                                .values(static_harvester_rowid=max_2xx_rowid)
                            )
            except Exception as exc:
                LOG.warning(
                    "static harvester commit failed for project %s: %s",
                    project.id,
                    exc,
                    exc_info=True,
                )

    def step_ledger_evidence(self, conn, project_id, goal_id, intent_id):
        from cyber_agent.scenarios.investigation.assets.coverage import (
            intent_exclusions,
        )

        return intent_exclusions(conn, project_id, intent_id)


    # -- Completion hooks -------------------------------------------------


    def validate_completion(self, conn, project, parsed):
        from cyber_agent.scenarios.investigation.assets.coverage import valid_exclusions

        repo.validate_sources(conn, project.id, parsed.from_facts)
        if all(source == "origin" for source in parsed.from_facts):
            if conn.execute(valid_exclusions(project.id).limit(1)).first() is None:
                raise repo.SolvingConflict(
                    "DAST completion requires verification Facts or backed exclusion ledger evidence"
                )
        from cyber_agent.scenarios.investigation import findings

        _, state = repo.scope(conn, project.id)
        goal_id = state["active_goal_id"]
        # Attack-surface coverage gate: every surface SubGoal must be settled.
        self.require_settled_subgoals(conn, project.id, goal_id)
        # Every in-scope, non-imported target needs a verification Fact or
        # backed ledger entry. Recon kinds stay outside the completion gate.
        untested = untested_target_assets(conn, project.id)
        if untested:
            raise repo.SolvingConflict(
                f"{len(untested)} in-scope target asset(s) lack project coverage: "
                "verify with a Fact or record a probe-backed exclusion ledger entry "
                f"for each before completion: {preview(untested)}"
            )
        # Evidence floor: a delivered severity claim is a report, not a note.
        thin = findings.thin_critical_high(conn, project.id, goal_id, countable_only=True)
        if thin:
            raise repo.SolvingConflict(
                "critical/high findings need at least 2 fact anchors with "
                "recorded evidence before completion: " + preview(thin)
            )
        # Enforced skeptic verification gate applies to ALL completion paths
        # (both goal_met and convergence exit): rejected high/critical findings
        # block any completion until independently re-verified or withdrawn, and
        # countable verified high/critical findings must not remain pending.
        from cyber_agent.scenarios.investigation import skeptic_verifier

        unresolved = skeptic_verifier.unresolved_enforced_findings(
            conn,
            project.id,
            goal_id,
            project_capabilities=getattr(project, "capabilities", None),
        )
        if unresolved:
            details = [
                f"#{item['finding_id']} {item['title']} ({item['state']}: {item['reason']})"
                for item in unresolved
            ]
            raise repo.SolvingConflict(
                "enforced skeptic verification blocks completion while high/critical "
                "findings remain pending or rejected — independently verify or withdraw "
                f"before completion: {preview(details)}"
            )
        counts = findings.root_severity_counts(conn, project.id, goal_id, countable_only=True)
        critical, high = counts.get("critical", 0), counts.get("high", 0)
        if critical >= 1 and high >= 3:
            return "goal_met"
        delivered = (
            f"delivered {critical} critical and {high} high verified finding(s) "
            "(unverified reports do not count)"
        )
        if finding_floor_required():
            raise repo.SolvingConflict(
                f"DAST completion floor not met: {delivered}, need at least "
                "1 critical and 3 high — continue testing before proposing "
                "completion"
            )
        # Convergence exit: the finding target measures the target, not the
        # work. Once coverage is closed (gates above) and exploration is
        # saturated, the project may conclude below the target.
        window = self.saturation_window()
        gaps = saturation_gaps(conn, project.id, goal_id, window) if window else []
        if gaps:
            raise repo.SolvingConflict(
                f"DAST finding target not met ({delivered}, target 1 critical "
                "and 3 high) and exploration is not yet saturated: "
                + "; ".join(gaps)
                + f" — continue testing; completion below the target needs the "
                f"last {window} concluded Steps to add no in-scope target asset "
                "and no finding"
            )
        has_findings = bool(sum(counts.values()))
        if not has_findings and not in_scope_target_count(conn, project.id):
            raise repo.SolvingConflict(
                "DAST completion without findings needs at least one in-scope "
                "target asset that was covered; none exists yet"
            )
        if risk_coverage.counts(conn, project.id)["gaps"]:
            return "completed_with_unverified_gaps"
        return "converged" if has_findings else "converged_no_findings"

    def validate_manual_finalize(self, conn, project):
        goals = repo.goals
        completion_id = conn.scalar(
            select(goals.c.achieved_via_intent_id)
            .where(goals.c.project_id == project.id, goals.c.status == "achieved")
            .order_by(goals.c.achieved_at.desc(), goals.c.pk_id.desc()).limit(1)
        )
        if not completion_id:
            raise repo.SolvingConflict("no completion proposal is awaiting confirmation")
        completion = repo.intent_view(conn, project.id, repo.record(conn, repo.intents, project.id, completion_id))
        repo.validate_sources(conn, project.id, completion["from_facts"])

    def project_detail(self, conn, project):
        from cyber_agent.scenarios.investigation.dast.materials import (
            MATERIAL_PATH,
            token_from_url,
        )

        detail = repo.detail(conn, project.id)
        if token_from_url(detail.get("workspace_url")):
            detail["workspace_url"] = None  # Keep the download capability out of UI/history.
            detail["material"] = {"path": MATERIAL_PATH, "state": "extracted_on_worker"}
        return detail


def DastScenario(database, dispatcher_config):
    return InvestigationScenario.configured(database, dispatcher_config, DastBinding)
