"""Prompt assembly for InvestigationScenario: the stage template filled with the
FGS working view (fenced as untrusted data), wake sources, heat, worker
asset history and the binding's context."""

import os
from types import SimpleNamespace

from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput
from cyber_agent.scenarios.investigation import (
    browser_policy,
    capability_flags,
    executor_roles,
    operator_ask,
    policy_engine,
    runtime_telemetry,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
)
from cyber_agent.scenarios.investigation.prompting import render_prompt, stage_templates
from cyber_agent.security.data_envelope import DataEnvelope

# Assets whose history enters one Execute prompt; the rest stay readable via get_asset_context.
WORKER_HISTORY_ASSETS = 8


def previous_decision(runs, goal_id):
    """The last completed Decide's own account of its decision, so the next
    round continues it instead of reconstructing it from the graph."""
    from cyber_agent.scenarios.investigation.fgs.context import (
        NOTE_CHARS,
        short,
    )

    previous = next(
        (
            run
            for run in reversed(runs)
            if run.task_kind == DECIDE
            and run.context.get("goal_id") == goal_id
            and run.status == "succeeded"
            and run.result is not None
            and run.result.tool_name == "finish_decide"
        ),
        None,
    )
    if previous is None:
        return None
    return {
        "finished_at": previous.finished_at,
        "summary": short(previous.result.arguments.get("summary"), NOTE_CHARS),
    }


class PromptAssembly:
    """Mixed into InvestigationScenario; uses its binding, config and database."""

    def _prompt(self, conn, project, state, kind, intent, runs=()):
        templates = stage_templates(state.get("prompts_json"), self.binding.prompts())
        context = self._prompt_context(conn, project, state, kind, intent, runs)
        return render_prompt(templates[kind], context)

    @staticmethod
    def _is_db_conn(conn) -> bool:
        from unittest.mock import NonCallableMock

        return (
            conn is not None
            and hasattr(conn, "execute")
            and not isinstance(conn, NonCallableMock)
        )

    @classmethod
    def _decide_runtime_telemetry(cls, conn, project, state, runs):
        policy = None
        run_list = list(runs or ())
        if cls._is_db_conn(conn):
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
        obs_by_run, prims_by_run, finds_by_run, facts_by_run = (
            runtime_telemetry.load_run_output_counts(conn, project.id, run_list)
        )
        telemetry = runtime_telemetry.render_runtime_telemetry(
            project,
            run_list,
            policy=policy,
            observations_by_run=obs_by_run,
            primitives_by_run=prims_by_run,
            findings_by_run=finds_by_run,
            facts_by_run=facts_by_run,
        )
        budget = telemetry.get("budget") or {}
        has_signal = bool(
            budget.get("total_tokens")
            or budget.get("token_budget_limit") is not None
            or budget.get("state") not in {None, "ok"}
            or telemetry.get("high_block_prefixes")
            or telemetry.get("deprioritized_branches")
            or telemetry.get("branch_efficiency")
            or telemetry.get("advice")
        )
        return telemetry if has_signal else None

    @classmethod
    def _pending_review_queue(cls, conn, project_id):
        if not cls._is_db_conn(conn):
            return None
        from cyber_agent.scenarios.investigation import correction_tracker
        from cyber_agent.scenarios.investigation.fgs.context import short

        try:
            pending = correction_tracker.list_review_queue(
                conn, project_id, status="pending"
            )
        except (OperationalError, ProgrammingError) as exc:
            if not repo.is_missing_table_error(exc):
                raise
            return None
        if not pending:
            return None
        return {
            "pending_count": len(pending),
            "items": [
                {
                    "id": item["id"],
                    "target_kind": item["target_kind"],
                    "target_id": item["target_id"],
                    "trigger_fact_id": item.get("trigger_fact_id"),
                    "trigger_kind": item.get("trigger_kind"),
                    "reason": short(item.get("reason"), 200),
                }
                for item in pending[-8:][::-1]
            ],
        }

    @classmethod
    def _execute_role_context(cls, conn, project, detail, intent, flags):
        role = executor_roles.classify_role(
            intent.get("description") or "",
            title=intent.get("title"),
            requested_role=intent.get("executor_role"),
        )
        addon = executor_roles.role_prompt_addon(role)

        harnesses = []
        if role != "skeptic_verifier" and flags.get("harness_kit") and cls._is_db_conn(conn):
            from cyber_agent.scenarios.investigation import harness_kit

            try:
                raw_harnesses = harness_kit.list_harnesses(conn, project.id)
                harnesses = [
                    {
                        "id": h.get("id"),
                        "name": h.get("name"),
                        "harness_kind": h.get("harness_kind"),
                        "version": h.get("version"),
                        "script_path": h.get("script_path"),
                        "entrypoint": h.get("entrypoint")
                        or (h.get("self_test_json") or {}).get("entrypoint"),
                    }
                    for h in raw_harnesses[:8]
                ]
            except InvalidInput:
                harnesses = []
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise

        assets = [
            {
                "id": item.get("asset_id"),
                "kind": "endpoint",
                "label": item.get("asset_id"),
                "scope_status": "in_scope",
            }
            for item in (detail.get("worker_asset_history") or [])[:12]
            if isinstance(item, dict) and item.get("asset_id")
        ]

        if role == "skeptic_verifier":
            finding_claim = None
            poc = None
            baseline_traffic = []
            authorization_scope = None
            followup_id = intent.get("followup_finding_id")
            if cls._is_db_conn(conn):
                from sqlalchemy import select

                from cyber_agent.persistence import tables as t

                # Load declared authorization scope for isolated verification.
                try:
                    scope_rows = conn.execute(
                        select(
                            t.investigation_project_scopes.c.kind,
                            t.investigation_project_scopes.c.value,
                        )
                        .where(
                            t.investigation_project_scopes.c.project_id == project.id
                        )
                        .order_by(t.investigation_project_scopes.c.pk_id)
                    ).all()
                    if scope_rows:
                        authorization_scope = [
                            {"kind": kind, "value": value}
                            for kind, value in scope_rows
                            if kind != "scope_reason"
                        ]
                except (OperationalError, ProgrammingError) as exc:
                    if not repo.is_missing_table_error(exc):
                        raise

                if followup_id:
                    try:
                        row = (
                            conn.execute(
                                select(
                                    t.security_findings.c.id,
                                    t.security_findings.c.title,
                                    t.security_findings.c.threat_class,
                                    t.security_findings.c.severity,
                                    t.security_findings.c.risk_summary,
                                ).where(
                                    t.security_findings.c.project_id == project.id,
                                    t.security_findings.c.id == followup_id,
                                )
                            )
                            .mappings()
                            .one_or_none()
                        )
                        ctx_details = (
                            conn.execute(
                                select(
                                    t.investigation_finding_context.c.details_json
                                ).where(
                                    t.investigation_finding_context.c.project_id
                                    == project.id,
                                    t.investigation_finding_context.c.finding_id
                                    == followup_id,
                                )
                            ).scalar_one_or_none()
                        )
                        details = (
                            ctx_details if isinstance(ctx_details, dict) else {}
                        )
                        brief = (details.get("skeptic_verification") or {}).get(
                            "brief"
                        ) or {}
                        if brief.get("finding_claim"):
                            finding_claim = dict(brief["finding_claim"])
                        elif row is not None:
                            finding_claim = {
                                "id": row["id"],
                                "title": row["title"],
                                "severity": row["severity"],
                                "threat_class": row["threat_class"],
                                "claim": str(
                                    details.get("mechanism")
                                    or row["risk_summary"]
                                    or ""
                                )[:2000],
                                **(
                                    {"location": details["location"]}
                                    if details.get("location")
                                    else {}
                                ),
                                **(
                                    {"preconditions": details["preconditions"]}
                                    if details.get("preconditions")
                                    else {}
                                ),
                            }
                        if brief.get("poc_steps"):
                            poc = list(brief["poc_steps"])
                        elif details.get("reproduction_steps"):
                            poc = list(details["reproduction_steps"])
                        if brief.get("baseline_traffic"):
                            baseline_traffic = list(brief["baseline_traffic"])
                        if authorization_scope is None and brief.get("scope_summary"):
                            authorization_scope = brief["scope_summary"]
                    except (OperationalError, ProgrammingError) as exc:
                        if not repo.is_missing_table_error(exc):
                            raise

                    if not baseline_traffic:
                        try:
                            from cyber_agent.scenarios.investigation import (
                                traffic_evidence,
                            )

                            baseline_traffic = [
                                {
                                    "traffic_id": item.get("traffic_id"),
                                    "role": item.get("role") or "baseline",
                                    "method": item.get("method"),
                                    "url": item.get("url"),
                                    "status": item.get("status"),
                                    "note": item.get("note"),
                                    "evidence_role": "baseline",
                                }
                                for item in (
                                    traffic_evidence.listing(
                                        conn, project.id, followup_id
                                    )
                                    or ()
                                )[:8]
                            ]
                        except (OperationalError, ProgrammingError) as exc:
                            if not repo.is_missing_table_error(exc):
                                raise

            if finding_claim is None:
                finding_claim = {
                    "title": intent.get("title") or "",
                    "claim": str(intent.get("description") or "")[:2000],
                }
            role_slice = executor_roles.build_role_context_slice(
                role,
                assets=assets,
                traffic_samples=baseline_traffic,
                finding_claim=finding_claim,
                poc=poc,
                authorization_scope=authorization_scope,
                prior_execute_history=(),
            )
            return role, addon, role_slice

        active_primitives = [
            p
            for p in (detail.get("primitives") or [])
            if isinstance(p, dict) and (p.get("status") or "active") == "active"
        ]
        compact_primitives = [
            {
                "id": p.get("id"),
                "kind": p.get("kind"),
                "subtype": p.get("subtype"),
                "asset_id": p.get("asset_id"),
                "account_slot": p.get("account_slot"),
                "status": p.get("status", "active"),
                "summary": str(p.get("summary") or "")[:200],
            }
            for p in active_primitives[:16]
        ]
        object_pool = [
            {
                "id": p.get("id"),
                "subtype": p.get("subtype"),
                "asset_id": p.get("asset_id"),
                "account_slot": p.get("account_slot"),
                "summary": str(p.get("summary") or "")[:240],
                "attributes": p.get("attributes") or {},
            }
            for p in active_primitives
            if p.get("kind") == "domain_object_pool"
        ][:16]
        compact_hypotheses = [
            {
                "id": h.get("id"),
                "title": h.get("title"),
                "statement": str(h.get("statement") or "")[:500],
                "status": h.get("status"),
                "confidence": h.get("confidence"),
                "primitive_ids": list(h.get("primitive_ids") or [])[:8],
                "disproofs": list(h.get("disproofs") or [])[:8],
            }
            for h in (detail.get("hypotheses") or [])[:12]
            if isinstance(h, dict)
        ]
        role_slice = executor_roles.build_role_context_slice(
            role,
            assets=assets,
            object_pool=object_pool,
            harnesses=harnesses,
            primitives=compact_primitives,
            hypotheses=compact_hypotheses,
        )
        return role, addon, role_slice

    @staticmethod
    def _operator_hints_payload(hints):
        from cyber_agent.scenarios.investigation.fgs.context import encode

        return encode(
            {"operator_hints": [{"id": key, "content": text} for key, text in hints.items()]}
        )

    def _graph_and_hints(self, working):
        """The working view (Agent-written or target-derived data) goes inside
        one untrusted-data fence; operator Hints are returned separately."""
        from cyber_agent.scenarios.investigation.fgs.context import (
            encode,
            split_operator_hints,
        )

        hints = split_operator_hints(working)
        return DataEnvelope().wrap("graph", encode(working)), hints

    def _prompt_context(self, conn, project, state, kind, intent, runs=()):
        from cyber_agent.scenarios.investigation.fgs.context import (
            decide_context_extras,
            encode,
            rejected_finish,
            short,
            wake_view,
        )
        from cyber_agent.scenarios.investigation.fgs.pages import prompt_context

        detail = repo.detail(conn, project.id)
        goal = next(
            goal for goal in detail["goals"] if goal["id"] == state["active_goal_id"]
        )
        flags = repo._resolve_flags(conn, project.id, project=project, state=state)
        repo.enrich_detail_for_planning(
            conn,
            project.id,
            detail,
            project=project,
            state=state,
            flags=flags,
            goal_id=goal["id"],
        )
        isolated_enabled = capability_flags.is_enabled(
            flags,
            "isolated_browser_contexts",
            project_capabilities=getattr(project, "capabilities", None),
        )
        preface = None
        sources = ()
        reports = {}
        if kind == DECIDE:
            from cyber_agent.scenarios.investigation.fgs.context import (
                WAKE_ITEMS,
                products_slice,
            )

            sources = repo.pending_triggers(
                conn,
                project.id,
                state["reason_checkpoint_revision"],
                limit=None,
            )
            preview = sources[:WAKE_ITEMS]
            finding_events = [s for s in sources if s["kind"] == "finding"]
            if finding_events:
                from cyber_agent.scenarios.investigation.findings import wake_reports

                reports = wake_reports(
                    conn, project.id, goal["id"], [s["id"] for s in finding_events]
                )
                sources = [
                    {**s, "step_id": reports[str(s["id"])]["step_id"]}
                    if s["kind"] == "finding" and str(s["id"]) in reports
                    else s
                    for s in sources
                ]
                # Reserve space for Finding sources in a burst of Fact events.
                finding_slots = min(len(finding_events), WAKE_ITEMS)
                other_slots = WAKE_ITEMS - finding_slots
                preview = []
                for source in sources:
                    if source["kind"] == "finding" and finding_slots:
                        preview.append(source)
                        finding_slots -= 1
                    elif source["kind"] != "finding" and other_slots:
                        preview.append(source)
                        other_slots -= 1
            wake = wake_view(detail, preview, project.capabilities)
            for event in wake:
                if event["kind"] == "finding" and (
                    report := reports.get(str(event["id"]))
                ):
                    event.update(
                        finding_id=report["finding_id"], step_id=report["step_id"]
                    )
            repeated = None
            fact_only = None
            attributed = set()
            from cyber_agent.scenarios.investigation.fgs.context import (
                fact_only_steps,
                repeated_directions,
                scoped,
            )
            from cyber_agent.scenarios.investigation.findings import (
                finding_step_ids,
            )

            _, _, steps, goal_facts = scoped(detail, goal["id"])
            withdrawn = {f["id"] for f in goal_facts if f.get("withdrawn_at")}
            findings = "findings" in project.capabilities
            hyp_list = detail.get("hypotheses") or []
            hypothesis_tree_active = bool(flags.get("hypothesis_tree") and hyp_list)
            has_repeated = bool(
                repeated_directions(
                    steps,
                    set(),
                    hypotheses=hyp_list,
                    hypothesis_tree_active=hypothesis_tree_active,
                )
            )
            # Steps that proved something but reported no Finding; only scenes
            # that report Findings can have that gap.
            has_fact_only = findings and bool(
                fact_only_steps(steps, set(), withdrawn_fact_ids=withdrawn)
            )
            # Finding attribution is read once, only when a signal can fire.
            if has_repeated or has_fact_only:
                attributed = (
                    finding_step_ids(conn, project.id, goal["id"])
                    if findings and conn is not None
                    else set()
                )
                if has_repeated:
                    repeated = (
                        repeated_directions(
                            steps,
                            attributed,
                            hypotheses=hyp_list,
                            hypothesis_tree_active=hypothesis_tree_active,
                        )
                        or None
                    )
                if has_fact_only:
                    fact_only = (
                        fact_only_steps(steps, attributed, withdrawn_fact_ids=withdrawn)
                        or None
                    )
            extras = decide_context_extras(
                detail,
                goal["id"],
                steps=steps,
                finding_step_ids=attributed,
                capabilities=project.capabilities,
                capability_flags=flags,
            )
            products = products_slice(
                conn, project.id, goal["id"], project.capabilities
            )
            # Avoid duplicating primitives/hypotheses inside both preface.products
            # and canonical top-level preface fields.
            if isinstance(products, dict):
                products = dict(products)
                if "primitives" in extras:
                    products.pop("primitives", None)
                if "hypotheses" in extras:
                    products.pop("hypotheses", None)
                if not products:
                    products = None
            review_queue = self._pending_review_queue(conn, project.id)
            preface = {
                "previous_decision": previous_decision(runs, goal["id"]),
                "wake": wake,
                **({"wake_total": len(sources)} if len(sources) > WAKE_ITEMS else {}),
                "repeated_directions": repeated,
                "fact_only_steps": fact_only,
                "products": products,
                "review_queue": review_queue,
                **(
                    {"primitives": extras["primitives"]}
                    if "primitives" in extras
                    else {}
                ),
                **(
                    {"chain_opportunities": extras["chain_opportunities"]}
                    if "chain_opportunities" in extras
                    else {}
                ),
                **(
                    {"hypotheses": extras["hypotheses"]}
                    if "hypotheses" in extras
                    else {}
                ),
            }
            preface = {
                key: value for key, value in preface.items() if value is not None
            }
        execute_role = (
            executor_roles.classify_role(
                intent.get("description") or "",
                title=intent.get("title"),
                requested_role=intent.get("executor_role"),
            )
            if kind in (EXECUTE, EXECUTE_CONCLUDE) and intent is not None
            else None
        )
        # A deployment-wide switch, not a scene's: 0 turns the heat view off.
        heat_enabled = os.getenv("CYBER_AGENT_HEAT_VIEW", "1") != "0"
        heat_view = None
        if heat_enabled and kind in (DECIDE, EXECUTE):
            from cyber_agent.scenarios.investigation.fgs.digests import publish
            from cyber_agent.scenarios.investigation.fgs.heat import heat_projection

            heat_view = heat_projection(detail, goal["id"], wake_sources=sources)
            publish(conn, project.id, goal["id"], heat_view)
            if (
                kind == EXECUTE
                and intent
                and execute_role != "skeptic_verifier"
                and "asset_inventory" in project.capabilities
            ):
                worker_history = self._worker_asset_history(
                    conn, project.id, goal["id"], detail, intent
                )
                detail["worker_asset_history"] = worker_history["assets"]
                detail["worker_asset_history_more"] = worker_history["more"]
        working = prompt_context(
            detail,
            goal["id"],
            intent_id=intent["id"] if intent else None,
            preface=preface,
            overview=kind == DECIDE,
            structured=kind in (DECIDE, EXECUTE),
            wake_sources=sources,
            heat_view=heat_view,
            heat_enabled=heat_enabled,
        )
        if kind in (EXECUTE, EXECUTE_CONCLUDE) and execute_role == "skeptic_verifier":
            # Enforce true zero-history isolation in the working graph view.
            from cyber_agent.scenarios.investigation.fgs.context import product_ids
            from cyber_agent.scenarios.investigation.fgs.pages import (
                predecessor_product_ids,
            )

            for isolated_key in (
                "subgoal",
                "sibling_brief",
                "predecessors",
                "worker_asset_history",
                "worker_asset_history_more",
                "worker_asset_history_omitted",
                "worker_asset_history_ref",
            ):
                working.pop(isolated_key, None)
            all_steps = detail.get("intents") or []
            step_obj = next(
                (s for s in all_steps if s.get("id") == intent["id"]),
                intent,
            )
            own_produced = set(product_ids(step_obj))
            pred_fact_ids = set(predecessor_product_ids(step_obj, all_steps)) - own_produced
            if pred_fact_ids:
                if isinstance(working.get("facts"), list):
                    before_len = len(working["facts"])
                    working["facts"] = [
                        item
                        for item in working["facts"]
                        if not (isinstance(item, dict) and item.get("id") in pred_fact_ids)
                    ]
                    removed = before_len - len(working["facts"])
                    if removed and isinstance(working.get("fact_count"), int):
                        working["fact_count"] = max(0, working["fact_count"] - removed)
                if isinstance(working.get("omitted_fact_ids"), list):
                    remaining_omitted = [
                        fid for fid in working["omitted_fact_ids"] if fid not in pred_fact_ids
                    ]
                    if remaining_omitted:
                        working["omitted_fact_ids"] = remaining_omitted
                    else:
                        working.pop("omitted_fact_ids", None)
        rejected = rejected_finish(runs, intent["id"]) if intent else None
        if reports:
            from cyber_agent.scenarios.investigation.fgs.pages import (
                add_finding_verification,
            )
            add_finding_verification(working, reports)
        graph_yaml, hints = self._graph_and_hints(working)
        hints_context = (
            f"\n<operator_hints>\n{self._operator_hints_payload(hints)}\n</operator_hints>\n"
            if hints
            else ""
        )
        binding_extras = dict(self.binding.runtime_extras(conn, project, state, kind))
        if kind == DECIDE and isinstance(preface, dict):
            # Keep one canonical copy in <graph> preface; strip redundant copies from <runtime>.
            if "primitives" in preface:
                binding_extras.pop("active_primitives", None)
            if "chain_opportunities" in preface:
                binding_extras.pop("chain_opportunities", None)
            if "hypotheses" in preface:
                binding_extras.pop("hypothesis_tree", None)
        runtime_payload = {
            "scenario": str(self.project_type),
            "phase": kind,
            **(
                {
                    key: state[key]
                    for key in (
                        "elapsed_execution_seconds",
                        "budget_execution_seconds",
                        "remaining_execution_seconds",
                    )
                    if key in state
                }
                if kind == DECIDE
                else {}
            ),
            "browser_access": browser_policy.access_for(
                kind, intent, isolated_enabled=isolated_enabled
            ),
            **binding_extras,
            "approval_enabled": self.binding.approval_profile is not None,
            "capabilities": project.capabilities,
            **({"previous_finish_rejected": rejected} if rejected else {}),
        }
        role_prompt_addon = ""
        if kind == DECIDE:
            telemetry = self._decide_runtime_telemetry(conn, project, state, runs)
            if telemetry is not None:
                runtime_payload["runtime_telemetry"] = telemetry
                if telemetry.get("high_block_prefixes"):
                    runtime_payload.pop("gateway_telemetry", None)
        elif kind == EXECUTE and intent is not None:
            role, role_prompt_addon, role_slice = self._execute_role_context(
                conn, project, detail, intent, flags
            )
            runtime_payload["executor_role"] = role
            runtime_payload["browser_mode"] = browser_policy.browser_mode_for(
                intent, isolated_enabled=isolated_enabled
            )
            runtime_payload["role_context"] = role_slice
            runtime_payload["role_prompt_addon"] = role_prompt_addon
            if "gateway_telemetry" not in runtime_payload:
                gw = runtime_telemetry.read_gateway_telemetry(project.id)
                if gw and gw.get("high_block_prefixes"):
                    runtime_payload["gateway_telemetry"] = {
                        "high_block_prefixes": gw["high_block_prefixes"][:8],
                    }
        step_description = short(intent["description"], 32000) if intent else ""
        if role_prompt_addon and step_description:
            step_description = f"{step_description}\n\n{role_prompt_addon}"
        return {
            # Goal and Step are task text; origin material can be large and
            # stays readable through get_node(kind=origin).
            "origin": short(state["origin_description"], 16000),
            "goal": short(goal["description"], 32000),
            "graph_yaml": graph_yaml,
            "operator_hints_context": hints_context,
            "runtime_context": encode(runtime_payload),
            "intent_id": intent["id"] if intent else "",
            "intent_description": step_description,
            **(
                {"role_prompt_addon": role_prompt_addon}
                if role_prompt_addon
                else {}
            ),
            **(
                {"risk_coverage_context": self._risk_coverage_context(conn, project)}
                if kind == DECIDE
                else {}
            ),
            "operator_section": operator_ask.prompt_section(conn, project, kind),
        }

    @staticmethod
    def _risk_coverage_context(conn, project):
        """Decide's compact risk-coverage line for scenes with asset_intel."""
        if conn is None or "asset_intel" not in project.capabilities:
            return ""
        from cyber_agent.scenarios.investigation.assets import risk_coverage

        summary = risk_coverage.decide_summary(conn, project.id)
        return f"<risk_coverage>\n{summary}\n</risk_coverage>" if summary else ""

    @staticmethod
    def _worker_asset_history(conn, project_id, goal_id, detail, intent):
        from cyber_agent.scenarios.investigation.assets.history import history_many
        from cyber_agent.scenarios.investigation.fgs.context import PROMPT_BYTES

        step = next(s for s in detail["intents"] if s["id"] == intent["id"])
        # Target assets come first; Fact asset anchors are references, never
        # coverage or causal edges.
        asset_ids = list(dict.fromkeys([
            *(step.get("target_asset_ids") or []),
            *(asset for fact in detail["facts"]
              if fact["id"] in (step.get("from_facts") or [])
              for asset in fact.get("asset_ids") or []),
        ]))
        shown, omitted = asset_ids[:WORKER_HISTORY_ASSETS], asset_ids[WORKER_HISTORY_ASSETS:]
        # One byte budget for the whole block, shared by the pages; each page
        # trims itself and keeps a cursor for every omitted observation.
        pages = history_many(
            conn, project_id, goal_id, shown, limit=5,
            budget_bytes=PROMPT_BYTES // max(len(shown), 1),
        )
        entries = []
        for asset_id in shown:
            page = pages[asset_id]
            entries.append({
                "asset_id": asset_id,
                "evidence_status": page["evidence_status"],
                "view_version": page["view_version"],
                "next_cursor": page["next_cursor"],
                "read_more": {"view": "history", "asset_id": asset_id},
                "facts": page["facts"],
                "facts_truncated": page["facts_truncated"],
                "truncated": page.get("truncated", False),
                "observations": [{key: item.get(key) for key in
                                  ("id", "source_kind", "source_goal_id", "summary",
                                   "conditions", "conditions_source", "method_source",
                                   "conditions_truncated", "read_more")}
                                 | {"result": {key: (item.get("attributes") or {}).get(key)
                                               for key in ("status_code", "content_length", "page_title")},
                                    "result_truncated": bool(item.get("conditions_truncated"))}
                                 for item in page["items"]],
            })
        more = (
            {"omitted_asset_count": len(omitted), "asset_ids": omitted[:WORKER_HISTORY_ASSETS],
             "read_more": {"view": "history", "asset_id": omitted[0]}}
            if omitted else None
        )
        return {"assets": entries, "more": more}
