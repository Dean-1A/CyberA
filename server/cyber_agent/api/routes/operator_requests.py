"""Project-scoped operator question endpoints (browser-decoupled ask_operator)."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes.login_browser import same_origin
from cyber_agent.core import operator_requests
from cyber_agent.core.projects.models import ProjectNotFound
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.repository import list_runs

router = APIRouter(
    prefix="/api/projects/{project_id}/operator-requests",
    tags=["operator-requests"],
)
Services = Annotated[object, Depends(services)]


class AnswerOperatorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    answer: str = Field(min_length=1, max_length=8000)


class CancelOperatorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(default="operator_cancelled", min_length=1, max_length=256)


def _require_project(container, project_id: str):
    """The project, after closing questions whose Run has since ended."""
    with container.database.connection() as conn:
        try:
            project = get_project(conn, project_id)
        except ProjectNotFound as exc:
            raise HTTPException(404, "项目不存在") from exc
        project.require_capability("operator_questions")
        active = [run.run_id for run in list_runs(conn, project_id, pending_only=True)]
    operator_requests.cancel_ended(project_id, active)
    return project


@router.get("")
def list_operator_requests(
    project_id: str,
    container: Services,
    pending_only: bool = Query(default=False),
):
    _require_project(container, project_id)
    return {
        "project_id": project_id,
        "requests": operator_requests.list_for_project(
            project_id, pending_only=pending_only
        ),
    }


@router.post("/{request_id}/answer")
def answer_operator_request(
    project_id: str,
    request_id: str,
    body: AnswerOperatorRequest,
    request: Request,
    container: Services,
):
    same_origin(request)
    _require_project(container, project_id)
    return operator_requests.answer(project_id, request_id, body.answer)


@router.post("/{request_id}/cancel")
def cancel_operator_request(
    project_id: str,
    request_id: str,
    request: Request,
    container: Services,
    body: CancelOperatorRequest | None = None,
):
    same_origin(request)
    _require_project(container, project_id)
    reason = body.reason if body is not None else "operator_cancelled"
    return operator_requests.cancel_by_operator(project_id, request_id, reason=reason)
