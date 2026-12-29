from __future__ import annotations

from typing import Annotated, Literal

import httpx
from dispatcher_contracts import Approval, ApprovalDecisionRequest
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from cyber_agent.api.dependencies import services
from cyber_agent.core.projects.approvals import (
    decide_for_project,
    project_approval_history,
    project_approvals,
)
from cyber_agent.core.projects.models import ProjectStatus, ProjectType
from cyber_agent.core.projects.read_views import (
    project_summary_counts,
    visible_projects,
)
from cyber_agent.core.projects.repository import get_project, set_title
from cyber_agent.core.runs.repository import RunNotFound, get_run, list_runs
from cyber_agent.scenarios.investigation.completion_summary import (
    attach_completion_summaries,
    build_completion_summary,
)
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject
from cyber_agent.scenarios.investigation.model_recovery import recover_project

CreateProjectRequest = CreateDastProject

router = APIRouter(prefix="/api/projects", tags=["projects"])
Services = Annotated[object, Depends(services)]


class StatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["active", "paused"]


class TitleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=300)


class ApprovalDecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    approved: bool = Field(strict=True)
    note: str = Field(default="", max_length=2048)
    decided_by: str = Field(min_length=1, max_length=256)


@router.get("/{project_id}/approvals", response_model=list[Approval])
def approvals(project_id: str, container: Services):
    return project_approvals(container, project_id)


@router.get("/{project_id}/approvals/history")
def approval_history(
    project_id: str,
    container: Services,
    status: Literal["all", "approved", "denied", "expired", "cancelled"] = "all",
    offset: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
):
    return project_approval_history(
        container, project_id, status=status, offset=offset, limit=limit
    )


@router.post("/{project_id}/approvals/{approval_id}/decision", response_model=Approval)
def decide_approval(
    project_id: str, approval_id: str, body: ApprovalDecisionBody, container: Services
):
    return decide_for_project(
        container, project_id, approval_id, ApprovalDecisionRequest(**body.model_dump())
    )


def _require_runtime_profile(container, profile: str | None) -> None:
    """Fail fast on unknown profiles instead of 403-ing on the first run."""
    if not profile:
        return
    if container.coordinator is None:
        raise HTTPException(503, "Dispatcher is not configured")
    capabilities = container.coordinator.client.capabilities()
    available = capabilities.runtime_profiles
    if profile not in available:
        raise HTTPException(
            422,
            f"unknown runtime profile: {profile} (available: {sorted(available)})",
        )
    # Only DAST selects a profile; its project browser needs a browser service runtime.
    services = capabilities.browser_service_runtime_profiles
    if services is not None and profile not in services:
        raise HTTPException(
            422,
            f"runtime profile {profile} does not provide the project browser service "
            f"(available: {sorted(services)})",
        )


@router.post("", status_code=201)
def create_project(body: CreateProjectRequest, container: Services):
    from cyber_agent.scenarios.investigation.dast.materials import token_from_url

    if token_from_url(body.workspace_url or ""):
        raise HTTPException(422, "managed material URLs may only be created by ZIP upload")
    _require_runtime_profile(container, body.runtime_profile)
    return container.projects.create(body.model_dump(mode="json"))


@router.post("/dast", status_code=201)
async def create_dast_project(request: Request, container: Services):
    """Create with an optional ZIP; no separately addressable pending upload."""
    from pydantic import ValidationError
    from starlette.datastructures import UploadFile

    from cyber_agent.scenarios.investigation.dast import materials

    async with request.form(max_files=1, max_fields=1, max_part_size=32 * 1024) as form:
        raw = form.get("request")
        upload = form.get("material")
        if (set(form) - {"request", "material"} or not isinstance(raw, str)
                or (upload is not None and not isinstance(upload, UploadFile))):
            raise HTTPException(422, "expected request JSON and optional material ZIP")
        try:
            body = CreateDastProject.model_validate_json(raw)
        except ValidationError as exc:
            entry = next((e["msg"] for e in exc.errors() if e["loc"] == ("entry_url",)), None)
            raise HTTPException(422, entry or "invalid DAST project request") from None
        if upload is None:
            return await run_in_threadpool(create_project, body, container)
        if body.workspace_url:
            raise HTTPException(422, "material and workspace_url are mutually exclusive")
        if not (upload.filename or "").lower().endswith(".zip"):
            raise HTTPException(422, "material must be a ZIP file")
        await run_in_threadpool(_require_runtime_profile, container, body.runtime_profile)
        token, url = await run_in_threadpool(materials.save, upload.file)
        try:
            # Release the multipart spool before creation can schedule a worker.
            await upload.close()
            return await run_in_threadpool(
                container.projects.create,
                body.model_copy(update={"workspace_url": url}).model_dump(mode="json")
            )
        except BaseException:
            await run_in_threadpool(materials.discard, token)
            raise


@router.get("")
async def project_list(
    request: Request,
    container: Services,
    project_type: ProjectType | None = None,
    q: str | None = Query(None, max_length=200),
    status: ProjectStatus | None = None,
    order: Literal["created", "home"] = "created",
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    rows, total = await run_in_threadpool(
        visible_projects,
        container.database,
        project_type=project_type,
        limit=limit,
        offset=offset,
        q=q,
        order=order,
        status=status,
        enrich_rows=attach_completion_summaries,
    )
    return JSONResponse(content=rows, headers={"X-Total-Count": str(total)})


@router.get("/summary")
async def project_summary(container: Services):
    """Aggregate counts for homepage cards and scenario tabs."""
    return await run_in_threadpool(project_summary_counts, container.database)


@router.get("/runtime-profiles")
def runtime_profiles(container: Services):
    """Worker runtime profiles selectable at task creation (live from dispatcher)."""
    # The default is whatever DAST create_project falls back to.
    default = container.scenarios.get(ProjectType.DAST).binding.browser_runtime_profile
    if container.coordinator is None:
        return {"profiles": [], "default": default}
    capabilities = container.coordinator.client.capabilities()
    services = capabilities.browser_service_runtime_profiles
    return {
        "profiles": sorted(capabilities.runtime_profiles if services is None else services),
        "default": default,
    }


@router.get("/{project_id}")
def project_detail(project_id: str, container: Services):
    detail = container.projects.detail(project_id)
    if (
        isinstance(detail, dict)
        and "completion_summary" not in detail
        and "project" in detail
        and getattr(container, "database", None) is not None
    ):
        with container.database.snapshot() as conn:
            detail = {
                **detail,
                "completion_summary": build_completion_summary(
                    conn, detail["project"], detail=detail
                ),
            }
    return detail


@router.get("/{project_id}/heat")
def project_heat(project_id: str, container: Services):
    projection = container.projects.heat(project_id)
    if projection is None:
        return None
    return {
        **projection,
        "cold_cards": [
            {key: value for key, value in card.items() if key != "source_manifest"}
            for card in projection["cold_cards"]
        ],
    }


@router.put("/{project_id}/title")
def title(project_id: str, body: TitleRequest, container: Services):
    with container.projects.mutation(project_id) as (conn, _):
        return set_title(conn, project_id, body.title)


@router.put("/{project_id}/status")
def status(project_id: str, body: StatusRequest, container: Services):
    return container.projects.status(project_id, ProjectStatus(body.status))


@router.post("/{project_id}/recover-model-failure")
def recover_model_failure(project_id: str, container: Services):
    try:
        return recover_project(container.projects, project_id)
    except httpx.HTTPError as exc:
        raise HTTPException(503, "Dispatcher session recovery verification unavailable") from exc
    except RuntimeError as exc:
        # The dispatcher answered with a malformed resume-check payload.
        raise HTTPException(502, "Dispatcher returned an invalid recovery verification") from exc


@router.delete("/{project_id}", status_code=204)
def delete_project(project_id: str, container: Services):
    container.projects.delete(project_id)


def runs_for(container, project_id):
    with container.database.connection() as conn:
        get_project(conn, project_id)
        return list_runs(conn, project_id)


@router.get("/{project_id}/runs")
def runs(project_id: str, container: Services):
    local = runs_for(container, project_id)
    remote = {}
    if local and container.coordinator:
        remote = {
            run.id: run
            for run in container.coordinator.client.get_runs(
                [run.run_id for run in local]
            )
        }
    summaries = []
    for run in local:
        execution = remote.get(run.run_id)
        summaries.append(
            {
                "run_id": run.run_id,
                "scenario": run.scenario,
                "task_kind": run.task_kind,
                "work_ref": run.work_ref,
                "worker": run.worker_profile,
                "llm_model_id": run.spec.llm_model_id,
                "environment_id": run.environment_id,
                "status": run.status,
                "created_at": run.created_at,
                "finished_at": run.finished_at,
                "parent_run_ids": run.spec.correlation.parent_run_ids,
                "model_switch": run.context.get("model_switch"),
                "resumed_from_session": execution.resumed_from_session
                if execution
                else False,
                "error_detail": run.error_detail,
                "event_count": execution.event_count if execution else run.event_count,
                "model": execution.model if execution else None,
                "attempts": execution.attempts if execution else [],
                "usage": execution.usage if execution else None,
                "budget": execution.budget if execution else run.context.get("budget"),
                "agent_budget": run.spec.execution.agent_budget,
                "settlement": run.spec.execution.settlement,
                "reason_cause": run.context.get("reason_cause"),
                "trigger_sources": run.context.get("trigger_sources"),
                "result": run.result,
            }
        )
    return {"runs": summaries}


@router.get("/{project_id}/runs/{run_id:path}/input")
def run_input(project_id: str, run_id: str, container: Services, response: Response):
    """Read the persisted model input, without consulting the current graph."""
    with container.database.connection() as conn:
        get_project(conn, project_id)
        run = get_run(conn, run_id)
        if run.project_id != project_id:
            raise RunNotFound("Run does not belong to this Project")
        response.headers["Cache-Control"] = "no-store"
        imported = isinstance(run.context.get("historical_import"), dict)
        return {
            "view": "run_start",
            "run_id": run.run_id,
            "goal_id": run.context.get("goal_id"),
            "spec_sha256": run.spec_sha256,
            "frozen_at": run.created_at,
            "prompt": run.spec.prompt.model_dump(mode="json"),
            "resume_session_from": run.spec.resume_session_from,
            "status": run.status,
            "input_provenance": "persisted_run_spec",
            "historical_import": imported,
            "history_available": not imported,
            "session_history_available": False,
            "history_note": (
                "历史导入 Run：此处展示持久化 RunSpec，未确认是否完整保存了当时实际模型输入。"
                if imported else "保存的是本 Run 的冻结启动输入；冻结记录本身不证明已投递给模型。"
            ) + "接续会话历史及启动后的工具回执不在此视图中。",
        }


@router.get("/{project_id}/runs/{run_id:path}/events")
def events(
    project_id: str,
    run_id: str,
    container: Services,
    since: int = Query(0, ge=0),
    limit: int = Query(2000, ge=1, le=2000),
):
    if not container.coordinator:
        raise HTTPException(503, "Dispatcher is not configured")
    return {
        "events": container.coordinator.events(
            project_id, run_id, since=since, limit=limit
        )
    }


@router.get("/{project_id}/timeline")
def timeline(project_id: str, container: Services):
    local = runs_for(container, project_id)
    events = []
    if container.coordinator:
        for run in local[-100:]:
            for item in container.coordinator.events(project_id, run.run_id):
                events.append(
                    {
                        **item,
                        "run_id": run.run_id,
                        "task_kind": run.task_kind,
                        "work_ref": run.work_ref,
                    }
                )
    return {
        "events": sorted(
            events,
            key=lambda item: (
                item.get("recorded_at", ""),
                item["run_id"],
                item.get("seq", 0),
            ),
        )
    }


@router.get("/{project_id}/sandboxes")
def sandboxes(project_id: str, container: Services):
    local = runs_for(container, project_id)
    if not container.coordinator:
        raise HTTPException(503, "Dispatcher is not configured")
    grouped = {}
    for run in local:
        if run.environment_id:
            grouped.setdefault(run.environment_id, []).append(
                {
                    "run_id": run.run_id,
                    "task_kind": run.task_kind,
                    "work_ref": run.work_ref,
                    "llm_model_id": run.spec.llm_model_id,
                }
            )
    return {
        "sandboxes": [
            {
                "environment": container.coordinator.client.get_environment(identity),
                "runs": owners,
            }
            for identity, owners in grouped.items()
        ]
    }


@router.get("/{project_id}/sandbox")
def sandbox(
    project_id: str,
    container: Services,
    run_id: str | None = Query(None, max_length=128),
):
    local = runs_for(container, project_id)
    if run_id is not None:
        local = [run for run in local if run.run_id == run_id]
        if not local:
            raise HTTPException(404, "Run is not owned by this Project")
    environment_id = next(
        (run.environment_id for run in reversed(local) if run.environment_id), None
    )
    if not environment_id:
        raise HTTPException(404, "execution environment not found")
    if not container.coordinator:
        raise HTTPException(503, "Dispatcher is not configured")
    return container.coordinator.client.get_environment(environment_id)
