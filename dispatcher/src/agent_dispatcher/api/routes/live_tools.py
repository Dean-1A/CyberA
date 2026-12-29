from typing import Any

from dispatcher_contracts import LiveToolCall
from dispatcher_contracts.models import Identifier
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from agent_dispatcher.runs.live_tools import LoginWaitUnavailable


class ControlRequest(BaseModel):
    kind: str = Field(pattern=r"^(steer|stop|checkpoint)$")
    message: str = Field(min_length=1, max_length=4000)
    expected_attempt: int | None = Field(default=None, ge=1)


class ResultPreflightRequest(BaseModel):
    attempt: int = Field(strict=True, ge=1)
    tool_name: Identifier
    arguments: dict[str, Any]


class ControlAck(BaseModel):
    attempt: int = Field(ge=1)
    control_id: str = Field(min_length=1, max_length=64)


def create_live_tools_router(gateway, dependencies, preflight=None):
    router = APIRouter()

    if preflight is not None:

        @router.post("/v1/runtime/runs/{run_id:path}/result-preflight")
        def result_preflight(
            run_id: str,
            body: ResultPreflightRequest,
            token: str = Depends(dependencies.approval_capability),
        ):
            return preflight.check(
                run_id, body.attempt, token, body.tool_name, body.arguments
            )

    @router.post("/v1/runtime/runs/{run_id:path}/tools")
    def invoke(
        run_id: str,
        body: LiveToolCall,
        token: str = Depends(dependencies.approval_capability),
    ):
        return gateway.invoke(run_id, body, token)

    @router.get("/v1/runtime/runs/{run_id:path}/tool-waits/{request_id}")
    def wait_status(
        run_id: str,
        request_id: str,
        attempt: int = Query(ge=1),
        token: str = Depends(dependencies.approval_capability),
    ):
        try:
            return gateway.wait_status(run_id, attempt, request_id, token)
        except LoginWaitUnavailable:
            raise HTTPException(503, "Human login status is temporarily unavailable") from None

    @router.get("/v1/runtime/runs/{run_id:path}/control")
    def poll(
        run_id: str,
        attempt: int = Query(ge=1),
        token: str = Depends(dependencies.approval_capability),
    ):
        return gateway.service.poll_control(run_id, attempt, token) or {}

    @router.post("/v1/runtime/runs/{run_id:path}/control/ack")
    def acknowledge(
        run_id: str,
        body: ControlAck,
        token: str = Depends(dependencies.approval_capability),
    ):
        gateway.service.ack_control(run_id, body.attempt, token, body.control_id)
        return {"acknowledged": True}

    @router.post("/v1/runs/{run_id:path}/control")
    def enqueue(
        run_id: str, body: ControlRequest, client: str = Depends(dependencies.client_id)
    ):
        return gateway.service.enqueue_control(
            run_id,
            client,
            body.kind,
            body.message,
            expected_attempt=body.expected_attempt,
        )

    return router
