"""Run drafting for InvestigationScenario: model choice under quota and stage
settings, the RunSpec with its prompt and tools, and claiming a draft."""

from dispatcher_contracts import (
    AgentRunSpecV1,
    ArchiveWorkspaceSpec,
    ExecutionPolicy,
    PromptSpec,
    RuntimeSpec,
)
from sqlalchemy import update

from cyber_agent.core.model_settings import (
    admit_model,
    approval_models,
    load_settings,
    stage_models,
)
from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus
from cyber_agent.core.projects.repository import set_status
from cyber_agent.core.runs.model_faults import quota_failed
from cyber_agent.core.runs.models import PENDING_STATUSES, RunDraft
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_runs
from cyber_agent.scenarios.investigation import (
    browser_policy,
    budgeting,
    capability_flags,
    executor_roles,
    operator_ask,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import FGS_VERSION
from cyber_agent.scenarios.investigation.fgs import results as fgs_results
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    DECIDE_KINDS,
    EXECUTE,
    EXECUTE_CONCLUDE,
    EXECUTE_KINDS,
)
from cyber_agent.scenarios.investigation.live_tools import tool_specs
from cyber_agent.scenarios.investigation.prompting import load_prompt


def _model_switch_context(parent, spec):
    """Run context for resuming a quota-exhausted session on another model."""
    return {
        "has_session_history": bool(parent.context.get("has_session_history")),
        "quota_models_tried": list(
            dict.fromkeys(
                [
                    *parent.context.get("quota_models_tried", []),
                    parent.spec.llm_model_id,
                ]
            )
        ),
        "model_switch": {
            "from_run_id": parent.run_id,
            "from_model": parent.spec.llm_model_id,
            "to_model": spec.llm_model_id,
            "reason": "quota_exhausted",
            "resume": True,
        },
    }


class RunDrafting:
    """Mixed into InvestigationScenario; uses its binding, config and database."""

    def quota_models(self, conn, project, parent, admit, selected=()):
        tried = set(parent.context.get("quota_models_tried", [])) | {
            parent.spec.llm_model_id
        }
        candidates = [
            m
            for m in stage_models(
                conn,
                self.project_type.value,
                parent.context.get("model_stage", parent.task_kind),
                selected,
            )
            if m not in tried
        ]
        if candidates and admit is not None:
            selector = getattr(admit, "resume_candidates", None)
            if selector is not None and parent.context.get(
                "model_input_context_budget"
            ):
                # Verified compatibility matters only when replaying a sized
                # session; without budget metadata plain capacity admission
                # governs the switch.
                candidates = selector(parent, candidates)
        if candidates == []:
            if quota_failed(parent):
                conn.execute(
                    update(project_runs)
                    .where(project_runs.c.run_id == parent.run_id)
                    .values(
                        context_json={**parent.context, "quota_no_alternative": True},
                        error_detail="模型额度耗尽，当前阶段没有已验证兼容的可用替代模型；保留会话供人工续跑。",
                    )
                )
                set_status(conn, project.id, ProjectStatus.FAILED)
            else:
                # Stuck slot without an alternative: stay on the model instead
                # of failing the project. The Dispatcher's bounded attempt
                # retries and the next failure re-derive this decision.
                candidates = [parent.spec.llm_model_id]
        return candidates

    def _draft_identity(self, project, state, runs, kind, intent, resume):
        """Run identity: work_ref, segment, base id, previous lineage, resume."""
        from cyber_agent.scenarios.investigation.model_recovery import recovery_boundary

        work_ref = intent["id"] if intent else DECIDE
        segment = budgeting.execution(intent).get("segment", 0) if intent else 0
        signature = work_ref if intent else str(state["frontier_revision"])
        if kind == DECIDE:
            latest_reason = next(
                (r for r in reversed(runs) if r.task_kind == DECIDE), None
            )
            # After an explicit recovery epoch, any failed Decide keeps its
            # session resumable, not only quota faults.
            recovering = recovery_boundary(state) is not None
            resume = (
                latest_reason.run_id
                if latest_reason and (
                    quota_failed(latest_reason)
                    or (recovering and latest_reason.status == "failed")
                )
                else None
            )
            signature = (
                f"{signature}.{sum(1 for run in runs if run.task_kind == DECIDE)}"
            )
        if segment:
            signature += f"/segment-{segment}"
        base_id = f"{project.id}/{state['active_goal_id']}/{kind}/{signature}"
        if intent and not resume:
            resume = budgeting.execution(intent).get("resume_from")
        previous = [
            run
            for run in runs
            if run.run_id == base_id or run.run_id.startswith(base_id + "/retry-")
        ]
        return work_ref, segment, signature, base_id, previous, resume

    def _draft_blocked(self, conn, project, kind, previous, *, budget_previous):
        """True when this slot is already settled or retries are exhausted."""
        if previous and (
            previous[-1].status in PENDING_STATUSES
            or (
                previous[-1].status in {"succeeded", "yielded"}
                and previous[-1].spec.llm_model_id is not None
            )
        ):
            return True
        if (
            sum(
                run.status == "failed"
                and run.spec.llm_model_id is not None
                and not quota_failed(run)
                for run in budget_previous
            )
            >= self.config.max_scenario_attempts
        ):
            if kind.endswith("_conclude"):
                budgeting.abandon_settlement(
                    conn,
                    project.id,
                    previous[-1],
                    "收口多次执行失败；保留原会话与工件，交回 Decide 决定下一步。",
                )
            elif kind in EXECUTE_KINDS:
                # One Step the model layer keeps rejecting must not fail the whole
                # Project. Decide re-plans it; the rejected session is not resumed.
                code = previous[-1].context.get("dispatcher_error_code", "unknown")
                budgeting.abandon_settlement(
                    conn,
                    project.id,
                    previous[-1],
                    f"该 Step 在多条模型线路上连续失败（{code}），原会话已标记不可续接，"
                    "工件保留；resume_steps 将开启新会话。请改写任务或拆小后再继续，不要原样重试。",
                    outcome="model_unavailable",
                    session_unusable=True,
                )
            else:
                set_status(conn, project.id, ProjectStatus.FAILED)
            return True
        return False

    def _select_draft_models(self, conn, project, kind, parent, admit, selected):
        model_stage = kind
        if parent is not None:
            model_stage = parent.context.get("model_stage", model_stage)
        worker = (
            parent.worker_profile
            if parent
            else project.preferred_worker
            or self.binding.default_worker_profile()
            or self.config.worker_profile
        )
        models = (
            [parent.spec.llm_model_id]
            if parent
            else stage_models(conn, self.project_type.value, model_stage, selected)
        )
        switching = parent is not None and (
            quota_failed(parent) or self._model_stuck(parent)
        )
        if switching:
            models = self.quota_models(conn, project, parent, admit, selected)
        return worker, model_stage, models, switching

    def _model_stuck(self, parent):
        """True when the slot keeps failing on this model: switch to the next one.

        Any model-attributable failure counts; the Dispatcher's own attempt
        retries (same session, same model) run first, so only persistent
        failures reach here. The session itself is kept regardless. An empty
        pool is a no-op, not a failure: the slot simply retries in place."""
        return parent.status == "failed" and not quota_failed(parent)

    def draft_run(
        self,
        conn,
        project,
        state,
        runs,
        kind,
        intent,
        *,
        resume=None,
        admit=None,
        selected=(),
    ):
        from cyber_agent.scenarios.investigation.model_recovery import (
            budget_runs,
            recovery_boundary,
        )

        # Failures before the last explicit recovery epoch do not exhaust the
        # retry budget; the epoch itself is read from aggregate state.
        boundary = recovery_boundary(state)
        work_ref, segment, _, base_id, previous, resume = self._draft_identity(
            project, state, runs, kind, intent, resume
        )
        if self._draft_blocked(
            conn, project, kind, previous, budget_previous=budget_runs(previous, boundary)
        ):
            return None
        run_id = base_id if not previous else f"{base_id}/retry-{len(previous)}"
        session_parent = previous[-1].run_id if previous else resume
        parent = next((run for run in runs if run.run_id == session_parent), None)
        lineage_parent = session_parent
        if parent is not None and parent.spec.llm_model_id is None:
            parent = None
            session_parent = None
        options = self.binding.run_options(conn, project, state, kind, intent)
        if parent and state.get("runtime_spec_json") is not None:
            if RuntimeSpec.model_validate(state["runtime_spec_json"]) != parent.spec.runtime:
                raise repo.SolvingConflict("cannot resume a session across pinned runtimes")
        flags = repo._resolve_flags(conn, project.id, project=project, state=state)
        isolated_enabled = capability_flags.is_enabled(
            flags,
            "isolated_browser_contexts",
            project_capabilities=getattr(project, "capabilities", None),
        )
        browser_mode = (
            browser_policy.browser_mode_for(intent, isolated_enabled=isolated_enabled)
            if kind == EXECUTE and intent
            else "none"
        )
        browser_access = browser_policy.access_for(
            kind, intent, isolated_enabled=isolated_enabled
        )
        runtime = parent.spec.runtime if parent else options.get(
            "runtime",
            {
                "kind": self.config.runtime_kind,
                "profile": self.config.runtime_profile,
                "environment_key": f"cyber-agent/{project.id}",
                "workspace": (
                    ArchiveWorkspaceSpec(
                        identity=state["workspace_url"], source_url=state["workspace_url"]
                    )
                    if state["workspace_url"]
                    else None
                ),
            },
        )
        identity_sessions = None
        if (
            "project_browser" in CAPABILITIES.get(self.project_type, ())
            and kind == EXECUTE
        ):
            identity_sessions = browser_policy.identity_sessions(conn, project.id, intent)
            services = getattr(admit, "browser_service_profiles", None)
            if browser_access == "project":
                if identity_sessions is not None:
                    browser_policy.require_browser_service(runtime, services)
            elif browser_mode == "isolated_context":
                # Cold capacity cache (services is None) preserves identity_sessions
                # for isolated contexts; only drop if the profile is confirmed absent.
                if (
                    services is not None
                    and browser_policy.browser_service_available(runtime, services)
                    is False
                ):
                    identity_sessions = None
            elif not browser_policy.browser_service_available(runtime, services):
                # Without a confirmed browser service a non-browser Step runs without
                # identities rather than being rejected at Dispatcher admission.
                identity_sessions = None
        worker, model_stage, models, switching = self._select_draft_models(
            conn, project, kind, parent, admit, selected)
        if not models:
            return None
        settings = load_settings(conn)
        run_budget = settings.agent_runtime.budget(self.project_type.value, kind)
        now = utc_now()
        budget_seconds = self.execution_budget(conn)
        elapsed = int(project.elapsed_execution_seconds(now))
        left = budget_seconds - project.elapsed_execution_seconds(now)
        remaining = int(left)
        if remaining <= 0:
            return None
        deadline_labels = {"project_deadline_unix": str(now.timestamp() + left)}
        state = {
            **state,
            "elapsed_execution_seconds": elapsed,
            "budget_execution_seconds": int(budget_seconds),
            "remaining_execution_seconds": remaining,
        }
        run_budget = run_budget.model_copy(update={
            "max_seconds": min(run_budget.max_seconds or 86_400, remaining, 86_400)
        })
        approval_profile = (
            parent.spec.approval_profile
            if parent
            else self.binding.approval_profile
        )
        step_executor_role = (
            executor_roles.classify_role(
                intent.get("description") or "",
                title=intent.get("title"),
                requested_role=intent.get("executor_role"),
            )
            if intent is not None
            else None
        )
        spec = AgentRunSpecV1.create(
            run_id=run_id,
            correlation={
                "project_id": project.id,
                "scenario": self.project_type.value,
                "work_item_id": work_ref,
                "task_kind": kind,
                "parent_run_ids": [lineage_parent] if lineage_parent else [],
                **({"labels": deadline_labels} if deadline_labels else {}),
            },
            worker_profile=worker,
            llm_model_id=models[0],
            runtime=runtime,
            prompt=PromptSpec(
                text=(
                    load_prompt(
                        "model-switch.md", "cyber_agent.scenarios.investigation"
                    )
                    if parent.context.get("has_session_history")
                    else parent.spec.prompt.text
                )
                if switching
                else self._prompt(conn, project, state, kind, intent, runs),
                agents_md=self.binding.agent_instructions(),
            ),
            result_tools=fgs_results.tool_specs(
                kind,
                self.binding.result_models,
                browser="project_browser" in CAPABILITIES.get(self.project_type, ()),
            ),
            live_tools=tool_specs(
                kind,
                self.binding,
                browser_access=browser_access,
                operator_questions=operator_ask.exposed(conn, project, kind),
                executor_role=step_executor_role,
            ),
            execution=ExecutionPolicy(
                agent_budget=run_budget,
                settlement=kind.endswith("_conclude"),
                browser_access=browser_access,
                identity_sessions=identity_sessions,
            ),
            approval_profile=approval_profile,
            approval_model_ids=approval_models(settings, self.project_type.value)
            if approval_profile
            else [],
            resume_session_from=session_parent,
        )
        spec = admit_model(spec, models, admit, [draft.spec for draft in selected])
        if spec is None:
            return None
        context = {
            "goal_id": state["active_goal_id"],
            "model_stage": model_stage,
            "settings_version": settings.version,
            "model_pool_selection": parent is None and kind != EXECUTE_CONCLUDE,
            "runtime_version": FGS_VERSION,
            "segment": segment,
            "browser_mode": browser_mode,
        }
        if intent is not None:
            context["executor_role"] = step_executor_role
            if intent.get("sub_goal_id"):
                context["sub_goal_id"] = intent["sub_goal_id"]
        if browser_access == "project":
            context["browser_release_pending"] = True
        if switching:
            context.update(_model_switch_context(parent, spec))
        if kind in DECIDE_KINDS:
            context["reason_input_revision"] = state["frontier_revision"]
        return RunDraft(spec=spec, work_ref=work_ref, context=context)

    def claim_draft(self, conn, project, draft):
        now = utc_now()
        if draft.spec.correlation.task_kind in EXECUTE_KINDS:
            budgeting.set_execution(
                conn,
                project.id,
                draft.work_ref,
                last_execution_run_id=draft.spec.run_id,
            )
        if draft.spec.correlation.task_kind in DECIDE_KINDS:
            conn.execute(
                update(repo.aggregate)
                .where(repo.aggregate.c.project_id == project.id)
                .values(reason_run_id=draft.spec.run_id)
            )
            return
        conn.execute(
            update(repo.intents)
            .where(
                repo.intents.c.project_id == project.id,
                repo.intents.c.id == draft.work_ref,
            )
            .values(
                claimed_run_id=draft.spec.run_id,
                worker=draft.spec.worker_profile,
                last_heartbeat_at=now,
            )
        )
