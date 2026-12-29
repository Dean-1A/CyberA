"""Shared Investigation contract; concrete bindings own domain admission and results."""

import os
from collections import OrderedDict
from dataclasses import replace
from threading import Lock

from pydantic import TypeAdapter
from sqlalchemy import select
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus
from cyber_agent.core.projects.repository import set_status
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import (
    completion_summary,
    project_outcomes,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
)
from cyber_agent.scenarios.investigation.prompting import load_prompt
from cyber_agent.scenarios.investigation.results import RESULT_MODELS

HEAT_CACHE_PROJECTS = 64


def record_outcome_snapshot(
    conn,
    project,
    *,
    run_status: str,
    goal_outcome: str | None = None,
    reason: str = "completion",
    created_by: str = "system",
):
    """Persist an immutable ProjectOutcome snapshot on project completion/timeout.

    Safely no-ops when minimal SQLite unit-test fixtures omit
    ``investigation_project_outcomes``, without ever swallowing deadlocks or
    lock wait timeouts.
    """
    if not repo._is_db_conn(conn):
        return None
    project_id = project["id"] if isinstance(project, dict) else project.id
    try:
        summary = completion_summary.build_completion_summary(
            conn, {"id": project_id, "status": run_status}
        )
        effective_outcome = goal_outcome or summary.get("goal_outcome") or run_status
        prev = project_outcomes.get_outcome(conn, project_id, version=None)
        finding_reviews = dict(prev["finding_reviews"]) if prev else {}
        try:
            rows = conn.execute(
                select(
                    t.security_findings.c.id,
                    t.security_findings.c.verification_status,
                ).where(t.security_findings.c.project_id == project_id)
            ).all()
        except (OperationalError, ProgrammingError) as exc:
            if not repo.is_missing_table_error(exc):
                raise
            rows = []
        for fid, vstatus in rows:
            key = str(fid)
            if key not in finding_reviews:
                finding_reviews[key] = project_outcomes.default_finding_review(
                    fid, machine_reproduced=(vstatus == "verified")
                )
        return project_outcomes.create_outcome_snapshot(
            conn,
            project_id,
            run_status=run_status,
            goal_outcome=effective_outcome,
            summary=summary,
            finding_reviews=finding_reviews,
            reason=reason,
            created_by=created_by or "system",
        )
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise
        return None


def runtime_configuration(config, binding_type):
    """The Dispatcher config with this scenario's runtime: its
    CYBER_AGENT_<prefix>_RUNTIME_* settings, else the binding's default
    runtime profile, else the deployment's."""
    prefix = binding_type.env_prefix
    return replace(
        config,
        runtime_kind=os.getenv(
            f"CYBER_AGENT_{prefix}_RUNTIME_KIND", config.runtime_kind
        ),
        runtime_profile=os.getenv(
            f"CYBER_AGENT_{prefix}_RUNTIME_PROFILE",
            binding_type.default_runtime_profile or config.runtime_profile,
        ),
    )


class InvestigationBinding:
    project_type = None
    result_models = RESULT_MODELS
    prompt_package = None
    approval_profile = None
    approval_default = None
    env_prefix = None
    # Runtime profile when CYBER_AGENT_<env_prefix>_RUNTIME_PROFILE is unset.
    default_runtime_profile = None
    timeout_env = None

    def __init__(self):
        self._heat_cache = OrderedDict()
        self._heat_lock = Lock()

    def default_worker_profile(self):
        """CYBER_AGENT_<env_prefix>_WORKER_PROFILE: this scenario's Dispatcher
        Worker when the project names none (a deployment's global worker may
        lack the scenario's runtime)."""
        return os.getenv(f"CYBER_AGENT_{self.env_prefix}_WORKER_PROFILE", "").strip() or None

    @classmethod
    def from_environment(cls, config):
        return cls()

    @classmethod
    def configured_approval(cls):
        enabled = TypeAdapter(bool).validate_python(
            os.getenv(f"CYBER_AGENT_{cls.env_prefix}_APPROVAL_ENABLED", "true").strip()
        )
        return (
            os.getenv(
                f"CYBER_AGENT_{cls.env_prefix}_APPROVAL_PROFILE", cls.approval_default
            )
            if enabled
            else None
        )

    def agent_instructions(self):
        return (
            load_prompt("platform.md", "cyber_agent.scenarios.investigation")
            + "\n\n"
            + load_prompt("AGENTS.md", self.prompt_package)
        )

    def prompts(self):
        return {
            kind: load_prompt(f"{kind}.md", self.prompt_package)
            for kind in (DECIDE, EXECUTE, EXECUTE_CONCLUDE)
        }

    def create_project(self, conn, project, request):
        raise NotImplementedError

    def timeout_budget(self, timeout_seconds):
        value = os.getenv(self.timeout_env, "").strip() if self.timeout_env else ""
        return max(30, int(value)) if value.isdigit() else timeout_seconds

    def timed_out(self, project, timeout_seconds):
        return project.elapsed_execution_seconds(utc_now()) >= self.timeout_budget(timeout_seconds)

    def admission_status(self, conn, project):
        return ProjectStatus.ACTIVE

    def project_detail(self, conn, project):
        return repo.detail(conn, project.id)

    def project_heat(self, conn, project):
        """The FGS heat projection of the active Goal, recomputed only when a
        source changes (revisions, wake sources or the source-table fingerprint)."""
        from cyber_agent.scenarios.investigation.fgs.context import source_signature
        from cyber_agent.scenarios.investigation.fgs.fingerprint import (
            source_fingerprint,
        )
        from cyber_agent.scenarios.investigation.fgs.heat import heat_projection

        _, state = repo.scope(conn, project.id)
        goal_id = state["active_goal_id"]
        if not goal_id:
            return None
        sources = repo.pending_triggers(
            conn, project.id, state["reason_checkpoint_revision"], limit=None
        )
        key = (
            goal_id, state["frontier_revision"], state["asset_revision"],
            source_signature(sources),
            # Decide-side writes (SubGoals, planning, checkpoints) do not advance
            # the frontier, so key on the content of the tables the view reads.
            source_signature(source_fingerprint(conn, project.id)),
        )
        with self._heat_lock:
            cached = self._heat_cache.get(project.id)
            if cached is not None and cached[0] == key:
                self._heat_cache.move_to_end(project.id)
                return cached[1]
        finding_ids = [s["id"] for s in sources if s["kind"] == "finding"]
        if finding_ids:
            from cyber_agent.scenarios.investigation.findings import wake_reports

            reports = wake_reports(conn, project.id, goal_id, finding_ids)
            sources = [
                {**s, "step_id": reports[str(s["id"])]["step_id"]}
                if s["kind"] == "finding" and str(s["id"]) in reports else s
                for s in sources
            ]
        projection = heat_projection(
            repo.detail(conn, project.id), goal_id, wake_sources=sources
        )
        with self._heat_lock:
            self._heat_cache[project.id] = (key, projection)
            self._heat_cache.move_to_end(project.id)
            while len(self._heat_cache) > HEAT_CACHE_PROJECTS:
                self._heat_cache.popitem(last=False)
        return projection

    def advance_project(self, scenario, project):
        pass

    def accept_manual_completion(self, conn, project, parsed):
        outcome = self.validate_completion(conn, project, parsed)
        return self.achieve_goal(
            conn, project, parsed, parsed.worker, outcome, ended="manual"
        )

    def achieve_goal(self, conn, project, parsed, worker, outcome, *, ended, run_id=None):
        """Achieve the active Goal and record the completion outcome. Scenes with
        asset_intel append the risk-coverage section to the conclusion and keep
        its counts with the outcome (ended: complete or manual)."""
        description, details = parsed.description, {}
        if "asset_intel" in CAPABILITIES.get(self.project_type, ()):
            from cyber_agent.scenarios.investigation.assets import risk_coverage

            entries = risk_coverage.current(conn, project.id)
            description += "\n\n" + risk_coverage.report_section(entries, ended)
            # Counts and a high-water mark only: the entries as of completion
            # are the newest row per (asset, risk_area) with pk_id <= pk_max.
            details["risk_coverage"] = {
                **risk_coverage.counts(conn, project.id, entries),
                "completeness": risk_coverage.completeness(ended),
            }
        completion = repo.achieve_goal(
            conn, project.id, parsed.from_facts, description, worker, run_id=run_id
        )
        if outcome:
            repo.record_completion_outcome(
                conn, project.id, completion["id"], outcome, **details
            )
        return completion

    def validate_manual_finalize(self, conn, project):
        pass

    def run_options(self, conn, project, state, kind, intent):
        return {}

    def runtime_extras(self, conn, project, state, kind):
        """Scenario facts added to the prompt's ``<runtime>`` block."""
        return {}

    def live_tool_specs(self, kind):
        """Scenario live tools for ``kind``."""
        return []

    def report_finding_model(self):
        """The one report_finding schema: advertised to the Agent and validated
        on submission (findings.record)."""
        from cyber_agent.scenarios.investigation.findings import ReportFinding

        return ReportFinding

    def product_tool_specs(self, kind):
        from cyber_agent.scenarios.investigation.assets.tools import specs

        caps = CAPABILITIES.get(self.project_type, ())
        if "asset_inventory" in caps:
            return specs(
                kind,
                report_model=self.report_finding_model(),
                intel="asset_intel" in caps,
            )
        return []

    def handle_live_tool(self, conn, project, run, invocation, scenario):
        return None

    def step_ledger_evidence(self, conn, project_id, goal_id, intent_id):
        """Return valid Step-owned ledger entry IDs that allow finish_intent(fact_ids=[])."""
        return []

    def validate_completion(self, conn, project, parsed):
        raise NotImplementedError

    def saturation_window(self):
        """Trailing concluded Steps that must add nothing before a convergence
        exit; 0 turns the saturation check off."""
        value = os.getenv(f"CYBER_AGENT_{self.env_prefix}_SATURATION_STEPS", "").strip()
        return int(value) if value.isdigit() else 5

    def require_settled_subgoals(self, conn, project_id, goal_id):
        """Every SubGoal is achieved with a conclusion or abandoned with a reason."""
        from cyber_agent.scenarios.investigation.convergence import preview
        from cyber_agent.scenarios.investigation.fgs.graph import subgoal_rows

        open_subgoals = [
            f'{sg.get("id", "?")}: {(sg.get("description") or "")[:120]}'
            for sg in subgoal_rows(conn, project_id, goal_id)
            if sg["status"] == "open"
        ]
        if open_subgoals:
            raise repo.SolvingConflict(
                f"{len(open_subgoals)} SubGoal(s) still open — settle or abandon each "
                f"with a conclusion before completion: {preview(open_subgoals)}"
            )

    def complete_goal(self, conn, project, run, parsed):
        outcome = self.validate_completion(conn, project, parsed)
        self.achieve_goal(
            conn, project, parsed, run.worker_profile, outcome,
            ended="complete", run_id=run.run_id,
        )
        updated = set_status(conn, project.id, ProjectStatus.COMPLETED)
        record_outcome_snapshot(
            conn,
            updated or project,
            run_status=ProjectStatus.COMPLETED.value,
            goal_outcome=outcome,
            reason="complete_goal",
            created_by=getattr(run, "worker_profile", None) or "system",
        )

    def deletion_cleanup(self, conn, project):
        return None
