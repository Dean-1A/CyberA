from __future__ import annotations

from typing import Literal

from dispatcher_contracts import (
    Approval,
    ApprovalClassification,
    ApprovalClassificationRequest,
    ApprovalDecisionRequest,
    CreateApprovalRequest,
)
from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from agent_dispatcher.api.dependencies import ApiDependencies


class ApprovalHistoryQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_ids: list[str] = Field(min_length=1, max_length=10000)
    status: Literal["all", "approved", "denied", "expired", "cancelled"] = "all"
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=21, ge=1, le=101)


class ApprovalHistoryItem(Approval):
    decided_by: str = ""


def create_approvals_router(dependencies: ApiDependencies) -> APIRouter:
    router = APIRouter()

    @router.post(
        "/v1/runtime/approvals/classify",
        response_model=ApprovalClassification,
    )
    def classify_approval(
        body: ApprovalClassificationRequest,
        capability: str = Depends(dependencies.approval_capability),
    ) -> ApprovalClassification:
        service, classifier = dependencies.require_approvals()
        return service.classify(
            capability,
            body.tool,
            body.command,
            classifier,
        )

    @router.post("/v1/runtime/approvals", response_model=Approval)
    def request_approval(
        body: CreateApprovalRequest,
        capability: str = Depends(dependencies.approval_capability),
    ) -> Approval:
        service, classifier = dependencies.require_approvals()
        return service.request(capability, body, classifier=classifier)

    @router.get("/v1/runtime/approvals/{approval_id}", response_model=Approval)
    def get_runtime_approval(
        approval_id: str,
        capability: str = Depends(dependencies.approval_capability),
    ) -> Approval:
        service, _classifier = dependencies.require_approvals()
        return service.get(capability, approval_id)

    @router.post(
        "/v1/runtime/approvals/{approval_id}/consume",
        response_model=Approval,
    )
    def consume_runtime_approval(
        approval_id: str,
        capability: str = Depends(dependencies.approval_capability),
    ) -> Approval:
        service, _classifier = dependencies.require_approvals()
        return service.consume(capability, approval_id)

    @router.get("/v1/approvals", response_model=list[Approval])
    def list_approvals(
        client: str = Depends(dependencies.client_id),
    ) -> list[Approval]:
        service, _classifier = dependencies.require_approvals()
        return service.pending(client)

    @router.post("/v1/approvals/history", response_model=list[ApprovalHistoryItem])
    def approval_history(body: ApprovalHistoryQuery, client: str = Depends(dependencies.client_id)):
        service, _classifier = dependencies.require_approvals()
        return service.history(client, **body.model_dump())

    @router.get("/v1/approvals/{approval_id}", response_model=Approval)
    def get_client_approval(
        approval_id: str,
        client: str = Depends(dependencies.client_id),
    ) -> Approval:
        service, _classifier = dependencies.require_approvals()
        service.expire()
        return service.get_for_client(client, approval_id)

    @router.post("/v1/approvals/{approval_id}/decision", response_model=Approval)
    def decide_approval(
        approval_id: str,
        body: ApprovalDecisionRequest,
        client: str = Depends(dependencies.client_id),
    ) -> Approval:
        service, _classifier = dependencies.require_approvals()
        return service.decide(client, approval_id, body)

    return router
