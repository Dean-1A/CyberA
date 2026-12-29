"""Investigation Scenario port. Scheduling is FGS Decide/Execute; bindings own scenario specifics."""

from __future__ import annotations

import os
from datetime import timedelta
from types import SimpleNamespace

from sqlalchemy import func, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.model_settings import (
    load_settings,
)
from cyber_agent.core.projects.models import RUNNING_PROJECT_STATUSES, ProjectStatus
from cyber_agent.core.projects.repository import list_projects, set_status
from cyber_agent.core.runs.callbacks import ResultRejected
from cyber_agent.core.runs.model_faults import retain_quota_work
from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.core.runs.repository import RunConflict, list_run_states, list_runs
from cyber_agent.notifications import FeishuNotifier, TerminalProjectTracker
from cyber_agent.notifications.model_alerts import ModelErrorAlerter
from cyber_agent.notifications.models import ProjectSummary
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_runs, security_findings
from cyber_agent.scenarios.investigation import (
    budgeting,
    capability_flags,
    pacing,
    policy_engine,
    request_headers,
    runtime_telemetry,
    settings,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.binding import (
    record_outcome_snapshot,
    runtime_configuration,
)
from cyber_agent.scenarios.investigation.completion_summary import (
    build_completion_summary,
)
from cyber_agent.scenarios.investigation.fgs import FGS_VERSION
from cyber_agent.scenarios.investigation.fgs import scheduler as fgs_scheduler
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE_KINDS,
    EXECUTE,
    EXECUTE_CONCLUDE,
)
from cyber_agent.scenarios.investigation.scenario_drafting import RunDrafting
from cyber_agent.scenarios.investigation.scenario_prompts import PromptAssembly

# A Run that lost its Step has nothing left to finish; saying so stops retries.
STALE_RUN = (
    "本 Run 已不再持有这个任务（Goal 已切换，或任务已被收回、收口）；"
    "结果不会被采纳，无需重试，直接结束。"
)
NO_FACTS = (
    "本任务还没有保存任何 Fact，finish_intent 无法引用。先用 record_fact 保存"
    "有证据支持的 Fact，再调用 finish_intent{conclude}；如果做不完，用 "
    "save_checkpoint 保存进度后再结束。"
)

def settle_finish_fact_ids(cited, produced):
    """Finish citations degrade to this Intent's own persisted Facts.

    A wrong Fact reference (foreign or nonexistent id) must not burn retries
    and the settlement slot: keep the valid subset, or fall back to every
    product of this Intent. Returns None only when the Intent produced
    nothing at all, which is the one case still worth rejecting.
    """
    keep = list(dict.fromkeys(fact_id for fact_id in cited if fact_id in produced))
    if keep:
        return keep
    if produced:
        return sorted(produced)
    return None


# A freshly prepared result_committing Run wins over the DAST deadline, but a
# wedged commit must not keep an expired Project active forever.
RESULT_COMMITTING_GRACE_SECONDS = 300
NOTIFIED_STATUSES = frozenset(
    {ProjectStatus.COMPLETED, ProjectStatus.FAILED, ProjectStatus.TIMED_OUT}
)


def _finding_summary(conn, project_id) -> dict:
    """Severity aggregation feeding the terminal notification card."""
    grouped = conn.execute(
        select(
            security_findings.c.severity,
            func.count(),
        )
        .where(security_findings.c.project_id == project_id)
        .group_by(security_findings.c.severity)
    ).all()
    severities: dict[str, int] = {}
    total = 0
    for severity, count in grouped:
        severities[severity] = severities.get(severity, 0) + count
        total += count
    high_titles = (
        [
            row.title
            for row in conn.execute(
                select(security_findings.c.title)
                .where(
                    security_findings.c.project_id == project_id,
                    security_findings.c.severity.in_(("critical", "high")),
                )
                .order_by(security_findings.c.severity, security_findings.c.id)
                .limit(3)
            )
        ]
        if total
        else []
    )
    return {
        "finding_count": total,
        "finding_severities": severities,
        "high_finding_titles": high_titles,
    }


class InvestigationScenario(RunDrafting, PromptAssembly):
    def __init__(self, database, config, binding):
        self.database, self.config, self.binding = database, config, binding
        self.project_type = binding.project_type
        self.notifier = FeishuNotifier.from_env()
        self.terminal_tracker = TerminalProjectTracker()
        self.model_error_alerter = (
            ModelErrorAlerter(self.notifier) if self.notifier else None
        )

    def close(self):
        if self.notifier:
            self.notifier.close()

    @classmethod
    def configured(cls, database, dispatcher_config, binding_type):
        config = runtime_configuration(dispatcher_config, binding_type)
        return cls(database, config, binding_type.from_environment(config))

    def notify_transitions(self):
        if not self.notifier:
            return
        with self.database.connection() as conn:
            projects = []
            page_size = 1000
            while True:
                page = list_projects(
                    conn,
                    project_type=self.project_type,
                    limit=page_size,
                    offset=len(projects),
                )
                projects.extend(page)
                if len(page) < page_size:
                    break
            # Observe one complete snapshot, not individual pages: the tracker
            # replaces its previous state on each observation.
            expired = [p.id for p in projects if p.status == ProjectStatus.TIMED_OUT]
            unclaimed = (
                set(
                    conn.scalars(
                        select(repo.aggregate.c.project_id).where(
                            repo.aggregate.c.project_id.in_(expired),
                            repo.aggregate.c.deadline_notification_claimed_at.is_(None),
                        )
                    )
                )
                if expired
                else set()
            )
            summaries = []
            for project in projects:
                if (
                    project.status is ProjectStatus.TIMED_OUT
                    and project.id not in unclaimed
                ):
                    continue
                findings = (
                    _finding_summary(conn, project.id)
                    if project.status in NOTIFIED_STATUSES
                    else {}
                )
                summaries.append(
                    ProjectSummary(
                        **project.model_dump(),
                        fact_count=len(repo.rows(conn, repo.facts, project.id)) + 2,
                        intent_count=len(repo.rows(conn, repo.intents, project.id)),
                        **findings,
                        failure_reason="model_quota_exhausted"
                        if project.status is ProjectStatus.FAILED
                        and retain_quota_work(list_runs(conn, project.id))
                        else None,
                    )
                )
            if self.model_error_alerter is not None:
                self.model_error_alerter.check(
                    conn, project_titles={item.id: item.title for item in projects}
                )
        for project in self.terminal_tracker.observe(summaries):
            if project.status != ProjectStatus.TIMED_OUT:
                self.notifier.notify_project(project)
        for project in summaries:
            if project.status != ProjectStatus.TIMED_OUT:
                continue
            with self.database.transaction() as conn:
                claimed = conn.execute(
                    update(repo.aggregate)
                    .where(
                        repo.aggregate.c.project_id == project.id,
                        repo.aggregate.c.deadline_notification_claimed_at.is_(None),
                    )
                    .values(deadline_notification_claimed_at=utc_now())
                ).rowcount
            if not claimed:
                continue
            self.notifier.notify_project(project)

    def create_project(self, conn, project, request):
        self.binding.create_project(conn, project, request)
        # Creation-time settings, validated by the scene's create model; one
        # write for every scene, limited to what the project's capabilities offer.
        if chosen := {name: request[name] for name in settings.available(project) if name in request}:
            settings.save(conn, project, chosen)
        conn.execute(
            update(repo.aggregate)
            .where(repo.aggregate.c.project_id == project.id)
            .values(runtime_version=FGS_VERSION)
        )

    def after_create(self, project, request):
        if "recorded_egress" in project.capabilities:
            # Creation committed the project's pacing and custom headers; tell the gateway now.
            pacing.republish(self.database)
            request_headers.republish(self.database)
        if (
            "recorded_egress" in project.capabilities
            or "policy_enforcement" in project.capabilities
        ):
            policy_engine.republish_gateway_policies(self.database)

    def _project_budget(self, conn, project, state=None, runs=None):
        """Read billing counters only when the project has an effective limit."""
        if state is None and repo._is_db_conn(conn):
            state = conn.execute(
                select(repo.aggregate.c.capability_flags_json, repo.aggregate.c.token_budget_limit)
                .where(repo.aggregate.c.project_id == project.id)
            ).mappings().one_or_none()
            state = dict(state or {})
        flags = repo._resolve_flags(conn, project.id, project=project, state=state)
        if not capability_flags.is_enabled(
            flags,
            "token_budget",
            project_capabilities=getattr(project, "capabilities", None),
        ):
            return None
        policy = None
        if repo._is_db_conn(conn):
            try:
                policy = policy_engine.current_policy(conn, project.id)
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise
        if (
            policy is None
            and isinstance(state, dict)
            and state.get("token_budget_limit")
        ):
            policy = SimpleNamespace(token_budget_limit=state["token_budget_limit"])
        spec = getattr(policy, "policy", policy)
        if not (
            getattr(spec, "token_budget_limit", None)
            or getattr(spec, "wall_clock_limit_seconds", None)
        ):
            return None
        if runs is None:
            runs = (
                list_run_states(conn, project.id)
                if getattr(spec, "token_budget_limit", None) and repo._is_db_conn(conn)
                else ()
            )
        return runtime_telemetry.evaluate_project_budget(project, runs, policy=policy)

    def is_budget_exhausted(self, conn, project, state, runs=None) -> bool:
        status = self._project_budget(conn, project, state, runs)
        return bool(status and status.should_stop_dispatch)

    def validate_resume(self, conn, project):
        """Check under the project lock, even when the client has a stale status."""
        stop = self._budget_stop(self._project_budget(conn, project))
        if stop is None:
            return
        if stop["reason"] == "token_limit":
            raise RunConflict("Token 用量已达项目预算上限，暂时无法恢复。")
        raise RunConflict("Token 用量尚未核实，暂时无法恢复。")

    @staticmethod
    def _budget_stop(status):
        if status is None or status.token_budget_limit is None:
            return None
        if status.remaining_tokens == 0:
            reason = "token_limit"
        elif status.overdue_usage:
            reason = "usage_unavailable"
        else:
            return None
        return dict(
            reason=reason,
            total_tokens=status.total_tokens,
            token_budget_limit=status.token_budget_limit,
        )

    def project_detail(self, conn, project):
        detail = self.binding.project_detail(conn, project)
        # Consume the same read snapshot as the project, instead of opening a
        # second transaction in the HTTP route after a possible review change.
        detail["completion_summary"] = build_completion_summary(conn, project, detail=detail)
        if getattr(project, "status", None) == ProjectStatus.PAUSED:
            stop = self._budget_stop(self._project_budget(conn, project))
            if stop:
                detail["budget_stop"] = stop
        if values := settings.load(conn, project):
            detail["settings"] = values
        return detail

    def project_heat(self, conn, project):
        return self.binding.project_heat(conn, project)

    def admission_status(self, conn, project):
        return self.binding.admission_status(conn, project)

    def manual_achieve_goal(self, conn, project, goal_id, body):
        repo.require_idle(conn, project.id)
        _, state = repo.require_solving(conn, project.id)
        if state["active_goal_id"] != goal_id:
            raise repo.SolvingConflict("only the current Goal can be achieved")
        return self.binding.accept_manual_completion(conn, project, body)

    def finalize_project(self, conn, project):
        repo.require_idle(conn, project.id)
        _, state = repo.scope(conn, project.id)
        if state["phase"] != "awaiting_goal_decision":
            raise repo.SolvingConflict("Project is not awaiting a Goal decision")
        self.binding.validate_manual_finalize(conn, project)
        updated = set_status(conn, project.id, ProjectStatus.COMPLETED)
        record_outcome_snapshot(
            conn,
            updated or project,
            run_status=ProjectStatus.COMPLETED.value,
            reason="manual_finalize",
            created_by="operator",
        )
        return updated

    def advance_project(self, project):
        with self.database.transaction() as conn:
            current, state = repo.scope(conn, project.id, lock=True)
            if self.enforce_project_limits(conn, current, state):
                return
        with self.database.transaction() as conn:
            _, state = repo.scope(conn, project.id)
            budgeting.consume_settlement_yields(
                conn, project.id, state["active_goal_id"]
            )
            states = list_run_states(conn, project.id)
            held = self.held_run_ids(conn, project, states)
            protected = {
                run.work_ref
                for run in states
                if run.status in PENDING_STATUSES or run.run_id in held
            }
            repo.expire_manual_workers(
                conn,
                project.id,
                protected,
                int(os.getenv("CYBER_AGENT_SOLVING_INTENT_TIMEOUT", "15")),
            )
        self.binding.advance_project(self, project)

    def configured_timeout(self, conn):
        return (
            load_settings(conn).agent_runtime.project_timeout(self.project_type.value)
            or self.config.project_timeout_seconds
        )

    def execution_budget(self, conn):
        return self.binding.timeout_budget(self.configured_timeout(conn))

    def expire_project(self, conn, project):
        # The core Scenario port has no aggregate. Scheduling already holds it.
        return self.enforce_project_limits(conn, project)

    def enforce_project_limits(self, conn, project, state=None):
        """Stop admission under the project lock, including retries of frozen runs.

        A wall deadline is terminal. A token limit is reversible, so pause the
        project and retain open work until its budget is changed. Do not spend
        against provisional counters while the last callback is settling.
        """
        if project.status not in RUNNING_PROJECT_STATUSES:
            return True
        budget = None
        if self.binding.timed_out(project, self.configured_timeout(conn)):
            budget = self.execution_budget(conn)
        else:
            status = self._project_budget(conn, project, state)
            if status is None:
                return False
            if (
                status.wall_clock_limit_seconds is not None
                and status.elapsed_seconds >= status.wall_clock_limit_seconds
            ):
                budget = status.wall_clock_limit_seconds
            elif not self._budget_stop(status):
                return bool(status.token_budget_limit and status.pending_usage)
        now = utc_now()
        committing = conn.scalar(select(project_runs.c.run_id).where(
            project_runs.c.project_id == project.id,
            project_runs.c.task_kind != "report",
            project_runs.c.status == "result_committing",
            project_runs.c.updated_at > now - timedelta(seconds=RESULT_COMMITTING_GRACE_SECONDS),
        ).limit(1))
        if committing:
            return True
        if budget is None:
            set_status(conn, project.id, ProjectStatus.PAUSED)
        else:
            conn.execute(update(repo.aggregate).where(repo.aggregate.c.project_id == project.id)
                         .values(deadline_budget_seconds=budget))
            updated = set_status(conn, project.id, ProjectStatus.TIMED_OUT)
            record_outcome_snapshot(
                conn,
                updated or project,
                run_status=ProjectStatus.TIMED_OUT.value,
                goal_outcome="timed_out",
                reason="project_timed_out",
                created_by="system",
            )
        return True

    def held_run_ids(self, conn, project, states=None):
        """`states` are this project's list_run_states when the caller has them."""
        if project.status is not ProjectStatus.ACTIVE:
            return set()
        try:
            _, state = repo.scope(conn, project.id)
        except repo.SolvingNotFound:
            return set()
        if state["phase"] != "solving":
            return set()
        runs = [
            run
            for run in (states if states is not None else list_run_states(conn, project.id))
            if run.context.get("goal_id") == state["active_goal_id"]
        ]
        _, held = fgs_scheduler.conclude_slots(
            runs, repo.rows(conn, repo.intents, project.id)
        )
        return held

    def run_is_active(self, conn, project, run):
        _, state = repo.scope(conn, project.id)
        if run.task_kind in DECIDE_KINDS:
            return state["reason_run_id"] == run.run_id
        if (
            state["phase"] != "solving"
            or run.context.get("goal_id") != state["active_goal_id"]
        ):
            return False
        intent = repo.record(conn, repo.intents, project.id, run.work_ref)
        return intent["concluded_at"] is None and intent["claimed_run_id"] == run.run_id

    def project_limit(self, conn):
        admission = load_settings(conn).admission
        return admission.for_scenario(self.project_type.value).project_run_limit

    def reconcile(self, conn, project, capacity, *, admit=None):
        return fgs_scheduler.reconcile(self, conn, project, capacity, admit=admit)

    def drain_control_requests(self, conn, project):
        requests = []
        for intent in repo.rows(conn, repo.intents, project.id):
            if not budgeting.execution(intent).get("checkpoint_requested"):
                continue
            if not intent["claimed_run_id"]:
                continue
            requests.append(
                (
                    intent["claimed_run_id"],
                    "checkpoint",
                    "规划器需要收回执行槽做检查；保存已确认进度后交接。",
                )
            )
            budgeting.set_execution(
                conn, project.id, intent["id"], checkpoint_requested=False
            )
        return requests


    def _finish_fact_ids(self, conn, project, run, cited):
        produced = {
            e["fact_id"]
            for e in repo.rows(conn, repo.edges, project.id)
            if e["intent_id"] == run.work_ref and e["edge_role"] == "product"
        }
        active_produced = produced
        if produced and conn is not None:
            active_produced = set(
                conn.scalars(
                    select(repo.facts.c.id).where(
                        repo.facts.c.project_id == project.id,
                        repo.facts.c.id.in_(produced),
                        repo.facts.c.withdrawn_at.is_(None),
                    )
                )
            )
        settled = settle_finish_fact_ids(
            cited, active_produced
        ) or settle_finish_fact_ids(cited, produced)
        if settled is None:
            goal_id = (getattr(run, "context", None) or {}).get("goal_id")
            if self.binding.step_ledger_evidence(conn, project.id, goal_id, run.work_ref):
                return []
        if settled is None:
            raise repo.SolvingConflict(
                NO_FACTS.format(
                    conclude="，或用 conclude_intent 连同结论 Fact 一起提交"
                    if getattr(run, "task_kind", None) == EXECUTE_CONCLUDE
                    else ""
                )
            )
        return settled

    def validate_result(self, conn, project, run, result):
        try:
            model = self.binding.result_models.get(result.tool_name)
            if model is None:
                raise repo.SolvingConflict(
                    f"unsupported investigation result tool: {result.tool_name}"
                )
            if result.tool_name == "finish_decide":
                if not self.run_is_active(conn, project, run):
                    raise repo.SolvingConflict(STALE_RUN)
                return
            repo.require_solving(conn, project.id)
            if not self.run_is_active(conn, project, run):
                raise repo.SolvingConflict(STALE_RUN)
            parsed = model.model_validate(result.arguments)
            if run.task_kind not in {EXECUTE, EXECUTE_CONCLUDE}:
                return
            intent = repo.record(conn, repo.intents, project.id, run.work_ref)
            if intent["claimed_run_id"] != run.run_id:
                raise repo.SolvingConflict(STALE_RUN)
            if result.tool_name == "conclude_intent":
                from cyber_agent.scenarios.investigation.assets.service import (
                    validate_fact_refs,
                )

                validate_fact_refs(
                    conn, project.id, parsed.fact.asset_ids, parsed.fact.observation_ids
                )
            elif result.tool_name == "finish_intent":
                # Validate ownership without altering the hashed callback payload.
                self._finish_fact_ids(conn, project, run, parsed.fact_ids)
        except (ValueError, LookupError) as exc:
            raise ResultRejected(str(exc)[:4000]) from exc

    def commit_external_result(self, project, run):
        pass

    @staticmethod
    def _parent_yield_reason(conn, project_id, run, intent) -> str | None:
        if run.task_kind != EXECUTE_CONCLUDE:
            return None
        parent_id = (
            getattr(getattr(run, "spec", None), "resume_session_from", None)
            or budgeting.execution(intent).get("last_execution_run_id")
        )
        if not parent_id:
            return None
        parent = next(
            (r for r in list_runs(conn, project_id) if r.run_id == parent_id),
            None,
        )
        if parent is None or parent.status != "yielded":
            return None
        parent_ctx = getattr(parent, "context", None) or {}
        parent_budget = getattr(parent, "budget", None) or (
            parent_ctx.get("budget") if isinstance(parent_ctx, dict) else None
        )
        if isinstance(parent_budget, dict):
            return parent_budget.get("yield_reason")
        return getattr(parent_budget, "yield_reason", None)

    def accept_result(self, conn, project, run):
        result = run.result
        model = self.binding.result_models.get(result.tool_name)
        if model is None:
            raise repo.SolvingConflict(
                f"unsupported investigation result tool: {result.tool_name}"
            )
        parsed = model.model_validate(result.arguments)
        if run.task_kind in {EXECUTE, EXECUTE_CONCLUDE}:
            if result.tool_name == "save_checkpoint":
                budgeting.checkpoint(
                    conn,
                    project.id,
                    run,
                    parsed.summary,
                    artifacts=parsed.artifact_paths,
                    outcome="needs_browser"
                    if parsed.needs_browser
                    else "infrastructure_blocked"
                    if parsed.infrastructure_blocked
                    else "blocked",
                )
            else:
                existing = result.tool_name == "finish_intent"
                intent = repo.record(conn, repo.intents, project.id, run.work_ref)
                parent_yield_reason = self._parent_yield_reason(
                    conn, project.id, run, intent
                )
                if parent_yield_reason == "planner_stop":
                    # A Step halted by Decide's stop_work must hand back to Decide
                    # (awaiting_replan) instead of auto-completing and unblocking
                    # depends_on children, while still preserving any submitted Fact.
                    if not existing:
                        from cyber_agent.scenarios.investigation import live_tools

                        live_tools.record_fact(conn, project.id, run.work_ref, parsed.fact)
                    budgeting.checkpoint(
                        conn,
                        project.id,
                        run,
                        parsed.summary if existing else parsed.fact.claim,
                        outcome="planner_stop",
                    )
                else:
                    finish_ids = (
                        self._finish_fact_ids(conn, project, run, parsed.fact_ids)
                        if existing
                        else None
                    )
                    ledger_evidence = (
                        self.binding.step_ledger_evidence(
                            conn, project.id, run.context["goal_id"], run.work_ref
                        )
                        if finish_ids == []
                        else None
                    )
                    repo.conclude(
                        conn,
                        project.id,
                        run.work_ref,
                        run.worker_profile,
                        None if existing else parsed.fact.model_dump(),
                        fact_ids=finish_ids,
                        ledger_evidence=ledger_evidence,
                    )
                    budgeting.set_execution(
                        conn,
                        project.id,
                        run.work_ref,
                        **(
                            {"last_conclude_run_id": run.run_id}
                            if run.task_kind == EXECUTE_CONCLUDE
                            else {}
                        ),
                        checkpoint=parsed.summary if existing else parsed.fact.claim,
                        awaiting_replan=False,
                        outcome="completed",
                    )
        if run.task_kind in DECIDE_KINDS:
            proposal = run.context.get("completion_proposal")
            if proposal:
                parsed_proposal = self.binding.result_models[
                    "complete_goal"
                ].model_validate(proposal)
                self.binding.complete_goal(conn, project, run, parsed_proposal)
                return
            repo.clear_reason(conn, project.id, run_id=run.run_id)
            repo.checkpoint(conn, project.id, run.context["reason_input_revision"])
            _, state = repo.scope(conn, project.id)
            if "quiet_decide" in project.capabilities:
                # Quiet Mode baseline: the open-goal set as this Decide left it.
                repo.record_goal_fingerprint(conn, project.id, state["active_goal_id"])
            runtime = load_settings(conn).agent_runtime
            delay = runtime.min_reason_interval_seconds
            repo.defer_reason(conn, project.id, delay)

    def release_run(self, conn, project, run):
        _, state = repo.scope(conn, project.id)
        if run.context.get("goal_id") != state["active_goal_id"]:
            return
        if run.task_kind in DECIDE_KINDS:
            repo.clear_reason(conn, project.id, run_id=run.run_id)
            return
        conn.execute(
            update(repo.intents)
            .where(
                repo.intents.c.project_id == project.id,
                repo.intents.c.id == run.work_ref,
                repo.intents.c.concluded_at.is_(None),
                repo.intents.c.claimed_run_id == run.run_id,
            )
            .values(claimed_run_id=None, worker=None, last_heartbeat_at=None)
        )

    def pause_project(self, conn, project):
        repo.clear_reason(conn, project.id)
        conn.execute(
            update(repo.intents)
            .where(
                repo.intents.c.project_id == project.id,
                repo.intents.c.concluded_at.is_(None),
            )
            .values(claimed_run_id=None, worker=None, last_heartbeat_at=None)
        )

    def delete_project(self, conn, project):
        cleanup = self.binding.deletion_cleanup(conn, project)
        repo.delete_project(conn, project.id)
        return cleanup  # Caller executes only after the deletion transaction commits.
