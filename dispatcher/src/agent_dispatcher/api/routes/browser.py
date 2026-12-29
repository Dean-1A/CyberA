"""The only HTTP entrance to the private project browser service."""

import hmac
import json
from typing import Annotated, Literal

from dispatcher_contracts import RuntimeSpec
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator

from agent_dispatcher.runs.browser import BrowserService

ProjectId = Annotated[str, Field(pattern=r"^proj_[a-f0-9]{32}$")]


class PrepareBrowser(BaseModel):
    model_config = ConfigDict(extra="forbid")
    runtime: RuntimeSpec
    account: Literal["A", "B"]
    ticket: str = Field(pattern=r"^lreq-[0-9a-f]{12}$")
    expires_at: float
    independent: bool = False
    entry_url: HttpUrl


class BrowserCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    attempt: int = Field(strict=True, ge=1)
    operation: Literal["call", "status", "takeover", "human", "handback", "identity"]
    epoch: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    request_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    arguments: dict = Field(default_factory=dict, repr=False)

    @model_validator(mode="after")
    def bounded_command(self):
        if len(json.dumps(self.arguments).encode()) > 250_000:
            raise ValueError("browser arguments exceed bounds")
        if self.operation not in {"status", "identity"} and (not self.epoch or not self.request_id):
            raise ValueError("browser actions require epoch and request_id")
        return self


class GatewayIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: ProjectId
    token: str = Field(pattern=r"^cai_[A-Za-z0-9_-]{43}$", repr=False)
    url: str = Field(min_length=8, max_length=8192, pattern=r"^https?://")


def create_browser_router(service, dependencies):
    router = APIRouter()

    def browser():
        return BrowserService(service, dependencies.require_runtime())

    def execute(operation):
        try:
            return {"ok": True, "result": operation()}
        except (TimeoutError, ConnectionError, OSError):
            # No raw socket/command data, and no retry of possibly executed actions.
            raise HTTPException(
                503, "browser transport failed; observe before repeating an action"
            ) from None

    @router.get("/v1/projects/{project_id}/browser/environment")
    def environment(
        project_id: ProjectId, client_id: str = Depends(dependencies.client_id)
    ):
        row = browser().project_environment(project_id, client_id)
        return {"environment_id": row["id"] if row else None}

    @router.post("/v1/projects/{project_id}/browser/prepare")
    def prepare(
        project_id: ProjectId,
        body: PrepareBrowser,
        client_id: str = Depends(dependencies.client_id),
    ):
        return execute(lambda: browser().prepare_project(project_id, client_id, body))

    @router.post("/v1/projects/{project_id}/browser/input/{run_id:path}")
    def project_input(
        project_id: ProjectId,
        run_id: str,
        body: BrowserCall,
        client_id: str = Depends(dependencies.client_id),
    ):
        return execute(
            lambda: browser().project_input(project_id, client_id, run_id, body)
        )

    @router.post("/v1/gateway/identity")
    def gateway_identity(body: GatewayIdentity, authorization: str | None = Header(default=None)):
        expected = service.config.gateway_identity_token
        if expected is None:
            raise HTTPException(503, "gateway identity injection is not configured")
        if not authorization or not hmac.compare_digest(
            authorization.encode(), b"Bearer " + expected.get_secret_value().encode()
        ):
            raise HTTPException(401, "gateway token required")
        return execute(lambda: browser().gateway_identity(body.project_id, body.token, body.url))

    @router.post("/v1/runtime/runs/{run_id:path}/browser")
    def worker(
        run_id: str,
        body: BrowserCall,
        token: str = Depends(dependencies.approval_capability),
    ):
        return execute(lambda: browser().invoke_worker(run_id, body, token))

    @router.post("/v1/runs/{run_id:path}/browser")
    def operator(
        run_id: str,
        body: BrowserCall,
        client_id: str = Depends(dependencies.client_id),
    ):
        return execute(lambda: browser().invoke_client(run_id, body, client_id))

    return router
