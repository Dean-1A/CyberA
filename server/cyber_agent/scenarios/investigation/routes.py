from __future__ import annotations

from contextlib import contextmanager
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    field_validator,
)
from sqlalchemy import update

from cyber_agent.api.dependencies import services
from cyber_agent.core.errors import InvalidInput
from cyber_agent.core.projects.repository import get_project
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import (
    capability_flags,
    pacing,
    policy_engine,
    request_headers,
    settings,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.export import (
    export_report,
    export_timeline,
    export_yaml,
)
from cyber_agent.scenarios.investigation.models import (
    CompleteRequest,
    ConcludeRequest,
    CreateGoalRequest,
    CreateHintRequest,
    CreateIntentRequest,
    ReopenRequest,
    WorkerRequest,
)

router = APIRouter(prefix="/api/projects/{project_id}", tags=["investigation"])
Services = Annotated[object, Depends(services)]


@contextmanager
def mutation(container, project_id):
    with container.projects.mutation(project_id, capability="fact_graph") as (
        conn,
        project,
    ):
        yield conn, project


@router.get("/facts")
def facts(project_id: str, container: Services):
    with container.database.connection() as conn:
        return repo.detail(conn, project_id)["facts"]


@router.get("/goals")
def goals(project_id: str, container: Services):
    with container.database.connection() as conn:
        return repo.detail(conn, project_id)["goals"]


@router.get("/intents")
def intents(project_id: str, container: Services):
    with container.database.connection() as conn:
        return repo.detail(conn, project_id)["intents"]


@router.get("/hints")
def hints(project_id: str, container: Services):
    with container.database.connection() as conn:
        return repo.detail(conn, project_id)["hints"]


@router.post("/hints", status_code=201)
def create_hint(project_id: str, body: CreateHintRequest, container: Services):
    with mutation(container, project_id) as (conn, _):
        return repo.create_hint(conn, project_id, body.content, body.creator)


@router.post("/goals", status_code=201)
def create_goal(project_id: str, body: CreateGoalRequest, container: Services):
    with mutation(container, project_id) as (conn, _):
        repo.require_idle(conn, project_id)
        return repo.create_goal(
            conn, project_id, body.description, body.seed_facts, body.proposed_by
        )


class GoalEdit(BaseModel):
    description: str = Field(min_length=1, max_length=100_000)


class MarkEvidenceViewedRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: StrictInt = Field(ge=1)
    viewer: str = Field(default="operator", min_length=1, max_length=128)

    @field_validator("viewer")
    @classmethod
    def _clean_viewer(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("viewer must not be blank")
        return cleaned


class HumanReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: StrictInt = Field(ge=1)
    reviewer: str = Field(default="operator", min_length=1, max_length=128)
    status: Literal["pending", "confirmed", "rejected", "needs_more_evidence"]
    note: str = Field(default="", max_length=4000)
    require_evidence_first: StrictBool = True

    @field_validator("reviewer")
    @classmethod
    def _clean_reviewer(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("reviewer must not be blank")
        return cleaned


class RetestStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: StrictInt = Field(ge=1)
    status: Literal["resolved", "still_present", "inconclusive"]
    retest_run_id: str | None = Field(default=None, min_length=1, max_length=256)
    note: str = Field(default="", max_length=4000)
    updated_by: str = Field(default="operator", min_length=1, max_length=128)

    @field_validator("updated_by")
    @classmethod
    def _clean_updated_by(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("updated_by must not be blank")
        return cleaned

    @field_validator("retest_run_id")
    @classmethod
    def _clean_retest_run_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("retest_run_id must not be blank")
        return cleaned


class ResolveReviewItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reviewer: str = Field(default="operator", min_length=1, max_length=128)
    status: Literal["reviewed", "dismissed", "resolved"] = "reviewed"
    resolution: dict[str, Any] | None = None

    @field_validator("reviewer")
    @classmethod
    def _clean_reviewer(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("reviewer must not be blank")
        return cleaned


def _require_ascii_param(
    value: str | None, name: str, *, max_len: int = 128
) -> str | None:
    if value is None:
        return None
    if (
        not value
        or len(value) > max_len
        or not value.isascii()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise InvalidInput(
            f"{name} must be a non-empty printable ASCII string (<= {max_len} chars)"
        )
    return value


@router.patch("/goals/{goal_id}")
def edit_goal(project_id: str, goal_id: str, body: GoalEdit, container: Services):
    _require_ascii_param(goal_id, "goal_id")
    with mutation(container, project_id) as (conn, _):
        repo.require_idle(conn, project_id)
        goal = repo.record(conn, repo.goals, project_id, goal_id)
        if goal["status"] != "active":
            raise repo.SolvingConflict("only an active Goal may be edited")
        conn.execute(
            update(repo.goals)
            .where(repo.goals.c.project_id == project_id, repo.goals.c.id == goal_id)
            .values(description=body.description)
        )
        return repo.public_row(repo.record(conn, repo.goals, project_id, goal_id))


@router.post("/goals/{goal_id}/achieve")
def achieve_goal(
    project_id: str, goal_id: str, body: CompleteRequest, container: Services
):
    _require_ascii_param(goal_id, "goal_id")
    with mutation(container, project_id) as (conn, project):
        return container.scenarios.get(project.project_type).manual_achieve_goal(
            conn, project, goal_id, body
        )


@router.post("/intents", status_code=201)
def create_intent(project_id: str, body: CreateIntentRequest, container: Services):
    with mutation(container, project_id) as (conn, _):
        repo.require_solving(conn, project_id)
        return repo.create_intent(
            conn,
            project_id,
            body.from_facts,
            body.description,
            body.creator,
            body.worker,
            requires_browser=body.requires_browser,
        )


@router.post("/intents/{intent_id}/heartbeat")
def heartbeat(
    project_id: str, intent_id: str, body: WorkerRequest, container: Services
):
    with mutation(container, project_id) as (conn, _):
        repo.require_solving(conn, project_id)
        repo.require_idle(conn, project_id, work_ref=intent_id)
        intent = repo.record(conn, repo.intents, project_id, intent_id)
        if intent["concluded_at"] or intent["worker"] not in {None, body.worker}:
            raise repo.SolvingConflict("Intent is completed or owned by another worker")
        conn.execute(
            update(repo.intents)
            .where(
                repo.intents.c.project_id == project_id, repo.intents.c.id == intent_id
            )
            .values(worker=body.worker, last_heartbeat_at=utc_now())
        )
        return repo.intent_view(
            conn, project_id, repo.record(conn, repo.intents, project_id, intent_id)
        )


@router.post("/intents/{intent_id}/release")
def release(project_id: str, intent_id: str, body: WorkerRequest, container: Services):
    with mutation(container, project_id) as (conn, _):
        repo.require_solving(conn, project_id)
        repo.require_idle(conn, project_id, work_ref=intent_id)
        intent = repo.record(conn, repo.intents, project_id, intent_id)
        if intent["concluded_at"] or intent["worker"] not in {None, body.worker}:
            raise repo.SolvingConflict("Intent is completed or owned by another worker")
        conn.execute(
            update(repo.intents)
            .where(
                repo.intents.c.project_id == project_id, repo.intents.c.id == intent_id
            )
            .values(worker=None, last_heartbeat_at=None)
        )
        return repo.intent_view(
            conn, project_id, repo.record(conn, repo.intents, project_id, intent_id)
        )


@router.post("/intents/{intent_id}/conclude")
def conclude(
    project_id: str, intent_id: str, body: ConcludeRequest, container: Services
):
    with mutation(container, project_id) as (conn, _):
        repo.require_idle(conn, project_id, work_ref=intent_id)
        return repo.conclude(
            conn, project_id, intent_id, body.worker, body.fact.model_dump()
        )


@router.post("/finalize")
def finalize(project_id: str, container: Services):
    with mutation(container, project_id) as (conn, project):
        return container.scenarios.get(project.project_type).finalize_project(
            conn, project
        )


@router.post("/reopen")
def reopen(project_id: str, body: ReopenRequest, container: Services):
    with mutation(container, project_id) as (conn, project):
        repo.require_idle(conn, project_id)
        result = repo.reopen_goal(
            conn, project_id, body.creator, body.fact.model_dump()
        )
    return {"project": container.projects.detail(project_id)["project"], **result}


@router.get("/export", response_class=PlainTextResponse)
def export(
    project_id: str,
    container: Services,
    format: Literal["yaml", "timeline", "report"] = Query("yaml"),
):
    with container.database.connection() as conn:
        return {
            "yaml": export_yaml,
            "timeline": export_timeline,
            "report": export_report,
        }[format](conn, project_id)


@router.get("/settings")
def project_settings(project_id: str, container: Services):
    """The settings this project's capabilities offer; empty when none do."""
    with container.database.connection() as conn:
        return settings.load(conn, get_project(conn, project_id))


@router.put("/settings")
def put_project_settings(
    project_id: str, body: settings.ProjectSettingsUpdate, container: Services
):
    """Settings an operator may change while the project runs; humans only."""
    with container.projects.mutation(project_id, capability="fact_graph") as (conn, project):
        saved = settings.save(conn, project, body.model_dump(exclude_none=True))
    if body.egress_pacing is not None:
        pacing.republish(container.database)  # Only pacing changes the gateway's map.
    if body.egress_headers is not None:
        request_headers.republish(container.database)
    return saved


@router.get("/capabilities")
def get_project_capabilities(project_id: str, container: Services):
    """Project-level capability feature flags (Shadow rollout & instant rollback)."""
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("fact_graph")
        return capability_flags.load(conn, project)


@router.put("/capabilities")
def put_project_capabilities(
    project_id: str,
    body: capability_flags.CapabilityFlagsUpdate,
    container: Services,
):
    """Toggle project-level capability pipelines for灰度 rollout or instant rollback."""
    changes = body.model_dump(exclude_none=True)
    with container.projects.mutation(project_id, capability="fact_graph") as (conn, project):
        saved = capability_flags.save(conn, project, changes)
    if "policy_enforcement" in changes:
        policy_engine.republish_gateway_policies(container.database)
    return saved


@router.get("/policy")
def get_project_policy(project_id: str, container: Services):
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("policy_enforcement")
        current = policy_engine.current_policy(conn, project_id)
        history = policy_engine.policy_history(conn, project_id)
        return {
            "current": current.model_dump(mode="json") if current is not None else None,
            "history": [item.model_dump(mode="json") for item in history],
        }


@router.put("/policy")
def put_project_policy(
    project_id: str,
    body: policy_engine.ProjectPolicySpec,
    container: Services,
):
    with container.projects.mutation(project_id, capability="policy_enforcement") as (conn, _):
        record = policy_engine.save_policy(conn, project_id, body)
    policy_engine.republish_gateway_policies(container.database)
    return record.model_dump(mode="json")


@router.get("/outcomes")
def list_project_outcomes(project_id: str, container: Services):
    from cyber_agent.scenarios.investigation import project_outcomes

    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("findings")
        return {"items": project_outcomes.list_outcomes(conn, project_id)}


@router.post("/outcomes/evidence-viewed")
def mark_outcome_evidence_viewed(
    project_id: str,
    body: MarkEvidenceViewedRequest,
    container: Services,
):
    from cyber_agent.scenarios.investigation import project_outcomes

    with container.projects.mutation(project_id, capability="findings") as (conn, _):
        return project_outcomes.mark_evidence_viewed(
            conn,
            project_id,
            body.finding_id,
            viewer=body.viewer,
        )


@router.post("/outcomes/human-review")
def submit_outcome_human_review(
    project_id: str,
    body: HumanReviewRequest,
    container: Services,
):
    from cyber_agent.scenarios.investigation import project_outcomes

    with container.projects.mutation(project_id, capability="findings") as (conn, _):
        return project_outcomes.record_human_review(
            conn,
            project_id,
            body.finding_id,
            reviewer=body.reviewer,
            status=body.status,
            note=body.note,
            require_evidence_first=body.require_evidence_first,
        )


@router.post("/outcomes/retest")
def submit_outcome_retest(
    project_id: str,
    body: RetestStatusRequest,
    container: Services,
):
    from cyber_agent.scenarios.investigation import project_outcomes

    with container.projects.mutation(project_id, capability="findings") as (conn, _):
        return project_outcomes.record_retest_status(
            conn,
            project_id,
            body.finding_id,
            status=body.status,
            retest_run_id=body.retest_run_id,
            note=body.note,
            updated_by=body.updated_by,
        )


@router.get("/review-queue")
def get_review_queue(
    project_id: str,
    container: Services,
    status: str | None = Query(None),
):
    from cyber_agent.scenarios.investigation import correction_tracker

    _require_ascii_param(status, "status", max_len=16)
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("fact_graph")
        return {"items": correction_tracker.list_review_queue(conn, project_id, status=status)}


@router.post("/review-queue/{item_id}/resolve")
def resolve_review_queue_item(
    project_id: str,
    item_id: str,
    body: ResolveReviewItemRequest,
    container: Services,
):
    from cyber_agent.scenarios.investigation import correction_tracker

    _require_ascii_param(item_id, "item_id")
    with container.projects.mutation(project_id, capability="fact_graph") as (conn, _):
        return correction_tracker.resolve_review_item(
            conn,
            project_id,
            item_id,
            reviewer=body.reviewer,
            status=body.status,
            resolution=body.resolution,
        )


@router.get("/primitives")
def get_primitives(
    project_id: str, container: Services, kind: str | None = Query(None)
):
    from cyber_agent.scenarios.investigation import primitives

    _require_ascii_param(kind, "kind", max_len=32)
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("primitive_graph")
        return {"items": primitives.list_primitives(conn, project_id, kind=kind)}


@router.get("/hypotheses")
def get_hypotheses(
    project_id: str, container: Services, goal_id: str | None = Query(None)
):
    from cyber_agent.scenarios.investigation import hypotheses

    _require_ascii_param(goal_id, "goal_id")
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("hypothesis_tree")
        return {"items": hypotheses.list_hypotheses(conn, project_id, goal_id=goal_id)}


@router.get("/passive-signals")
def get_passive_signals(
    project_id: str, container: Services, asset_id: str | None = Query(None)
):
    from cyber_agent.scenarios.investigation import passive_signals

    _require_ascii_param(asset_id, "asset_id")
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("passive_signals")
        return {"items": passive_signals.list_signals(conn, project_id, asset_id=asset_id)}


@router.get("/harnesses")
def get_harnesses(project_id: str, container: Services):
    from cyber_agent.scenarios.investigation import harness_kit

    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("harness_kit")
        return {"items": harness_kit.list_harnesses(conn, project_id, only_passed=False)}


@router.get("/oob-probes")
def get_oob_probes(project_id: str, container: Services):
    from cyber_agent.scenarios.investigation import oob_service

    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("oob_callbacks")
        return oob_service.poll_oob_interactions(conn, project_id)
