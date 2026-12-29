"""Decide and Execute live tools of the fact-graph scheduler."""

from typing import Literal

from pydantic import Field, StrictBool, field_validator, model_validator
from sqlalchemy import update

from cyber_agent.core.projects.models import CAPABILITIES
from cyber_agent.persistence.tables import project_runs
from cyber_agent.scenarios.investigation import budgeting
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import graph
from cyber_agent.scenarios.investigation.fgs.kinds import (
    CONCLUDE_KINDS,
    DECIDE,
    EXECUTE_KINDS,
)
from cyber_agent.scenarios.investigation.models import (
    CLAIM_CHARS,
    STEP_TITLE_CHARS,
    FactInput,
    StrictModel,
)
from cyber_agent.scenarios.investigation.prompting import tool_description


class StepDraft(StrictModel):
    from_facts: list[str] = Field(min_length=1, max_length=32)
    # One-line direction. Optional here; the model-facing schema requires it.
    title: str | None = Field(default=None, min_length=1, max_length=STEP_TITLE_CHARS)
    description: str = Field(min_length=1, max_length=100_000)
    priority: int = Field(default=5, ge=1, le=10)
    # Old frozen schemas may omit this. New model-facing schemas require a bool.
    requires_browser: StrictBool | None = None
    # Explicit browser concurrency mode; isolated_context runs concurrently with shared_project.
    browser_mode: Literal["shared_project", "isolated_context", "none"] | None = None
    # Optional specialist Tier-1 executor role hint; None lets the server auto-classify.
    executor_role: Literal[
        "recon_unpacker",
        "authz_logic",
        "injection_protocol",
        "chain_exploiter",
        "skeptic_verifier",
        "general",
    ] | None = None
    # Optional account whitelist for DAST Execute; None inherits all project accounts.
    accounts: list[Literal["A", "B"]] | None = Field(default=None, max_length=2)
    sub_goal_id: str | None = Field(default=None, min_length=1, max_length=128)
    followup_finding_id: int | None = Field(default=None, ge=1)
    target_asset_ids: list[str] = Field(default_factory=list, max_length=16)
    # Optional so Runs frozen before this field still validate. Empty means
    # claimable immediately. Ids must already exist; this call does not mint a key.
    depends_on: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("title")
    @classmethod
    def one_line_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or "\n" in value or "\r" in value:
            raise ValueError("title must be one non-empty line")
        return value

    @field_validator("accounts")
    @classmethod
    def unique_accounts(cls, value: list[Literal["A", "B"]] | None) -> list[Literal["A", "B"]] | None:
        if value is None:
            return None
        if len(value) != len(set(value)):
            raise ValueError("accounts must not contain duplicates")
        return sorted(value)

    @field_validator("depends_on")
    @classmethod
    def unique_dependencies(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value) or len(value) != len(set(value)):
            raise ValueError("depends_on must contain unique non-empty ids")
        if any(len(item) > 128 for item in value):
            raise ValueError("depends_on id is too long")
        return value


class AddStepsArguments(StrictModel):
    steps: list[StepDraft] = Field(min_length=1, max_length=8)


class AbandonStepsArguments(StrictModel):
    intent_ids: list[str] = Field(min_length=1, max_length=8)
    reason: str = Field(min_length=1, max_length=4000)


class WithdrawFactsArguments(StrictModel):
    fact_ids: list[str] = Field(min_length=1, max_length=32)
    reason: str = Field(min_length=1, max_length=4000)


class AddSubgoalArguments(StrictModel):
    description: str = Field(min_length=1, max_length=100_000)
    # Optional when consuming an old Run's frozen schema; required for new Runs.
    success_criteria: str | None = Field(default=None, min_length=1, max_length=4000)


class UpdateSubgoalArguments(StrictModel):
    subgoal_id: str = Field(min_length=1, max_length=128)
    summary: str = Field(min_length=1, max_length=4000)
    # The new summary's basis; the server rejects an empty list (validate_sources).
    evidence_fact_ids: list[str] = Field(min_length=1, max_length=32)
    # Optional so old frozen calls without it still parse; rewriting the
    # criteria of a live direction avoids abandoning a whole branch.
    success_criteria: str | None = Field(default=None, min_length=1, max_length=4000)
    # Narrowing or clarifying an over-broad line in place; the replaced text
    # stays in the SubGoal's revision history together with this reason.
    description: str | None = Field(default=None, min_length=1, max_length=4000)
    revision_reason: str | None = Field(default=None, min_length=1, max_length=4000)

    @model_validator(mode="after")
    def description_needs_reason(self):
        if self.description is not None and not (self.revision_reason or "").strip():
            raise ValueError("description requires revision_reason")
        return self


class CloseSubgoalArguments(StrictModel):
    """Close an open SubGoal with exactly one supported terminal outcome."""

    subgoal_id: str = Field(min_length=1, max_length=128)
    outcome: Literal["achieved", "abandoned"]
    evidence_fact_ids: list[str] = Field(default_factory=list, max_length=32)
    reason: str | None = Field(default=None, min_length=1, max_length=4000)
    summary: str | None = Field(default=None, min_length=1, max_length=4000)

    @model_validator(mode="after")
    def outcome_fields(self):
        if self.outcome == "achieved" and not self.evidence_fact_ids:
            raise ValueError("achieved requires evidence_fact_ids")
        if self.outcome == "abandoned" and not (self.reason or "").strip():
            raise ValueError("abandoned requires reason")
        return self


class ReopenSubgoalArguments(StrictModel):
    subgoal_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=4000)
    evidence_fact_ids: list[str] = Field(min_length=1, max_length=32)
    summary: str | None = Field(default=None, min_length=1, max_length=4000)


class ResumeStepsArguments(StrictModel):
    intent_ids: list[str] = Field(min_length=1, max_length=8)
    reason: str = Field(min_length=1, max_length=4000)
    requires_browser: StrictBool | None = None
    fresh_session: StrictBool = False


class GraphReadArguments(StrictModel):
    subgoal_id: str | None = Field(default=None, min_length=1, max_length=128)
    cursor: str | None = Field(default=None, max_length=384)
    limit: int = Field(default=20, ge=1, le=50)


class NodeReadArguments(StrictModel):
    digest_version_id: str | None = Field(default=None, min_length=64, max_length=64)
    kind: Literal[
        "origin", "goal", "subgoal", "step", "fact", "hint", "finding"
    ]
    id: str = Field(min_length=1, max_length=128)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=4096, ge=1, le=12000)


class StepOutputArguments(StrictModel):
    step_id: str = Field(min_length=1, max_length=128)
    cursor: str | None = Field(default=None, max_length=180)
    limit: int = Field(default=20, ge=1, le=100)
    event_id: int | None = Field(default=None, ge=1)
    offset: int = Field(default=0, ge=0)


class SiblingStepsArguments(StrictModel):
    limit: int = Field(default=10, ge=1, le=20)


class SearchSiblingTracesArguments(StrictModel):
    query: str = Field(min_length=2, max_length=200)
    limit: int = Field(default=10, ge=1, le=20)


class ReadSiblingTraceArguments(StrictModel):
    step_id: str = Field(min_length=1, max_length=128)
    cursor: str | None = Field(default=None, max_length=180)
    limit: int = Field(default=15, ge=1, le=50)
    event_id: int | None = Field(default=None, ge=1)
    offset: int = Field(default=0, ge=0)


class SteerArguments(StrictModel):
    run_id: str = Field(min_length=1, max_length=256)
    message: str = Field(min_length=1, max_length=4000)


class StopArguments(StrictModel):
    run_id: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=4000)


def specs(kind, binding):
    if kind == DECIDE:
        entries = {
            "add_steps": (
                AddStepsArguments,
                tool_description("add_steps"),
            ),
            "abandon_steps": (
                AbandonStepsArguments,
                tool_description("abandon_steps"),
            ),
            "withdraw_facts": (
                WithdrawFactsArguments,
                tool_description("withdraw_facts"),
            ),
            "add_subgoal": (
                AddSubgoalArguments,
                tool_description("add_subgoal"),
            ),
            "update_subgoal": (
                UpdateSubgoalArguments,
                tool_description("update_subgoal"),
            ),
            "close_subgoal": (
                CloseSubgoalArguments,
                tool_description("close_subgoal"),
            ),
            "reopen_subgoal": (
                ReopenSubgoalArguments,
                tool_description("reopen_subgoal"),
            ),
            "resume_steps": (
                ResumeStepsArguments,
                tool_description("resume_steps"),
            ),
            "propose_completion": (
                binding.result_models["complete_goal"],
                tool_description("propose_completion"),
            ),
            "get_worker_output": (
                StepOutputArguments,
                tool_description("get_worker_output"),
            ),
            "steer_work": (
                SteerArguments,
                tool_description("steer_work"),
            ),
            "stop_work": (StopArguments, tool_description("stop_work")),
        }
    elif kind in EXECUTE_KINDS | CONCLUDE_KINDS:
        from cyber_agent.scenarios.investigation.live_tools import (
            ProgressArguments,
            RecordFactArguments,
        )

        entries = {
            "report_progress": (
                ProgressArguments,
                tool_description("report_progress"),
            ),
            "record_fact": (
                RecordFactArguments,
                tool_description("record_fact"),
            ),
        }
        # Sibling step readback: an executor reuses sibling Steps'
        # preserved work and redacted traces without leaving its own Step.
        entries["list_sibling_steps"] = (
            SiblingStepsArguments,
            tool_description("list_sibling_steps"),
        )
        entries["search_sibling_traces"] = (
            SearchSiblingTracesArguments,
            tool_description("search_sibling_traces"),
        )
        entries["read_sibling_trace"] = (
            ReadSiblingTraceArguments,
            tool_description("read_sibling_trace"),
        )
    else:
        entries = {}
    entries.update(
        {
            "get_graph": (
                GraphReadArguments,
                tool_description("get_graph"),
            ),
            "get_node": (
                NodeReadArguments,
                tool_description("get_node"),
            ),
        }
    )
    result = []
    for name, (model, description) in entries.items():
        schema = model.model_json_schema()
        if name == "record_fact":
            # Some chat-completions providers encode $ref-only parameters as
            # strings. Expose the object shape explicitly before Pi validates it.
            schema["properties"]["fact"] = {
                **FactInput.model_json_schema(),
                "description": tool_description("schema.fact"),
            }
            schema["properties"]["fact"]["properties"]["claim"] = {
                **schema["properties"]["fact"]["properties"]["claim"],
                "maxLength": CLAIM_CHARS,
                "description": tool_description("schema.fact_claim"),
            }
        if name == "record_fact":
            schema["properties"]["corrects"]["description"] = tool_description(
                "schema.fact_corrects"
            )
        if name == "get_node":
            caps = CAPABILITIES.get(binding.project_type, ())
            kinds = list(schema["properties"]["kind"]["enum"])
            if "findings" not in caps:
                kinds = [k for k in kinds if k != "finding"]
            schema["properties"]["kind"]["enum"] = kinds
        if name == "add_steps":
            step_schema = schema["$defs"]["StepDraft"]
            # A followup Step adds evidence to a Finding; only scenes that
            # record Findings have one to follow up.
            if "findings" not in CAPABILITIES.get(binding.project_type, ()):
                step_schema["properties"].pop("followup_finding_id", None)
            step_schema["properties"]["title"] = {
                "type": "string",
                "minLength": 1,
                "maxLength": STEP_TITLE_CHARS,
                "pattern": "^[^\\r\\n]+$",
                "description": tool_description("schema.step_title"),
            }
            step_schema.setdefault("required", []).append("title")
            if "project_browser" in CAPABILITIES.get(binding.project_type, ()):
                step_schema["properties"]["requires_browser"] = {
                    "type": "boolean",
                    "description": tool_description("schema.requires_browser"),
                }
                step_schema.setdefault("required", []).append("requires_browser")
                step_schema["properties"]["accounts"] = {
                    "anyOf": [
                        {
                            "type": "array",
                            "items": {"type": "string", "enum": ["A", "B"]},
                            "maxItems": 2,
                            "uniqueItems": True,
                        },
                        {"type": "null"},
                    ],
                    "default": None,
                    "description": tool_description("schema.step_accounts"),
                }
            else:
                step_schema["properties"].pop("requires_browser", None)
                step_schema["properties"].pop("browser_mode", None)
                step_schema["properties"].pop("accounts", None)
            if "asset_inventory" not in CAPABILITIES.get(binding.project_type, ()):
                step_schema["properties"].pop("target_asset_ids", None)
        if name == "resume_steps":
            schema["properties"]["fresh_session"] = {
                "type": "boolean",
                "default": False,
                "description": tool_description("schema.resume_fresh_session"),
            }
            if "project_browser" in CAPABILITIES.get(binding.project_type, ()):
                schema["properties"]["requires_browser"] = {
                    "anyOf": [{"type": "boolean"}, {"type": "null"}],
                    "default": None,
                    "description": tool_description("schema.resume_requires_browser"),
                }
            else:
                schema["properties"].pop("requires_browser", None)
        if name == "add_subgoal":
            schema["properties"]["success_criteria"] = {
                "type": "string",
                "minLength": 1,
                "maxLength": 4000,
            }
            schema.setdefault("required", []).append("success_criteria")
        result.append(
            {"name": name, "description": description, "input_schema": schema}
        )
    return result


def execute(conn, project, run, invocation, scenario):
    name, args = invocation.tool_name, invocation.arguments
    goal_id = run.context["goal_id"]
    if name in {"get_graph", "get_node"}:
        from cyber_agent.scenarios.investigation.fgs import context, pages

        detail = repo.detail(conn, project.id)
        if name == "get_graph":
            value = GraphReadArguments.model_validate(args)
            products = context.products_slice(
                conn, project.id, goal_id, project.capabilities
            )
            return pages.graph_page(
                detail,
                goal_id,
                preface={"products": products} if products is not None else None,
                **value.model_dump(),
            )
        value = NodeReadArguments.model_validate(args)
        if value.digest_version_id is not None:
            from cyber_agent.scenarios.investigation.fgs.digests import member_slice

            return member_slice(
                conn,
                project.id,
                goal_id,
                value.digest_version_id,
                value.kind,
                value.id,
                offset=value.offset,
                limit=value.limit,
            )
        if value.kind == "finding":
            if "findings" not in project.capabilities:
                raise repo.SolvingNotFound("node kind is unavailable")
            from cyber_agent.scenarios.investigation import findings

            if not value.id.isdigit() or int(value.id) < 1:
                raise repo.SolvingNotFound("Finding is outside this project or Goal")
            sliced = findings.report_slice(
                conn,
                project.id,
                goal_id,
                int(value.id),
                value.offset,
                value.limit,
            )
            result = {
                "kind": "finding",
                "id": str(sliced["finding_id"]),
                "format": "json",
                "offset": sliced["offset"],
                "total_chars": sliced["total_chars"],
                "content": sliced["content"],
                "next_offset": sliced["next_offset"],
            }
            while context.nbytes(result) > context.READ_BYTES - 128:
                content = result["content"][: len(result["content"]) // 2]
                result["content"] = content
            end = result["offset"] + len(result["content"])
            result["next_offset"] = end if end < result["total_chars"] else None
            return result
        return pages.node_slice(
            detail,
            goal_id,
            value.kind,
            value.id,
            offset=value.offset,
            limit=value.limit,
        )
    if name == "list_sibling_steps":
        from cyber_agent.scenarios.investigation import worker_readback

        SiblingStepsArguments.model_validate(args)
        return worker_readback.list_siblings(conn, project, run, args)
    if run.task_kind != DECIDE:
        return None
    if name == "add_steps":
        value = AddStepsArguments.model_validate(args)
        return {
            "steps": graph.add_steps(
                conn,
                project.id,
                run.worker_profile,
                [item.model_dump() for item in value.steps],
                created_by_run_id=run.run_id,
            )
        }
    if name == "abandon_steps":
        value = AbandonStepsArguments.model_validate(args)
        return {
            "abandoned": graph.abandon_steps(
                conn, project.id, value.intent_ids, value.reason
            )
        }
    if name == "withdraw_facts":
        value = WithdrawFactsArguments.model_validate(args)
        return {
            "withdrawn": repo.withdraw_facts(
                conn,
                project.id,
                value.fact_ids,
                value.reason,
            )
        }
    if name == "add_subgoal":
        value = AddSubgoalArguments.model_validate(args)
        return {
            "subgoal": graph.add_subgoal(
                conn,
                project.id,
                goal_id,
                value.description,
                success_criteria=value.success_criteria,
                created_by_run_id=run.run_id,
            )
        }
    if name == "update_subgoal":
        value = UpdateSubgoalArguments.model_validate(args)
        return {
            "subgoal": graph.update_subgoal(
                conn,
                project.id,
                value.subgoal_id,
                value.summary,
                value.evidence_fact_ids,
                success_criteria=value.success_criteria,
                description=value.description,
                revision_reason=value.revision_reason,
                run_id=run.run_id,
            )
        }
    if name == "close_subgoal":
        value = CloseSubgoalArguments.model_validate(args)
        if value.outcome == "achieved":
            subgoal = graph.achieve_subgoal(
                conn,
                project.id,
                value.subgoal_id,
                value.evidence_fact_ids,
                summary=value.summary,
                run_id=getattr(run, "run_id", None),
            )
        else:
            subgoal = graph.abandon_subgoal(
                conn,
                project.id,
                value.subgoal_id,
                value.reason,
                summary=value.summary,
                run_id=getattr(run, "run_id", None),
                evidence_fact_ids=value.evidence_fact_ids,
            )
        return {"subgoal": subgoal, "outcome": value.outcome}
    if name == "reopen_subgoal":
        value = ReopenSubgoalArguments.model_validate(args)
        return {
            "subgoal": graph.reopen_subgoal(
                conn,
                project.id,
                value.subgoal_id,
                value.reason,
                value.evidence_fact_ids,
                summary=value.summary,
                run_id=getattr(run, "run_id", None),
            )
        }
    if name == "resume_steps":
        value = ResumeStepsArguments.model_validate(args)
        budgeting.resume(
            conn,
            project.id,
            value.intent_ids,
            value.reason,
            requires_browser=value.requires_browser,
            fresh_session=value.fresh_session,
        )
        return {"resumed": value.intent_ids, "fresh_session": value.fresh_session}
    if name == "propose_completion":
        value = scenario.binding.result_models["complete_goal"].model_validate(args)
        repo.validate_sources(conn, project.id, value.from_facts)
        outcome = scenario.binding.validate_completion(conn, project, value)
        conn.execute(
            update(project_runs)
            .where(project_runs.c.run_id == run.run_id)
            .values(
                context_json={**run.context, "completion_proposal": value.model_dump()}
            )
        )
        result = {"proposed": True, "from_facts": value.from_facts}
        if outcome:
            # Scenarios with more than one way to conclude name which one applied.
            result["outcome"] = outcome
        return result
    return None
