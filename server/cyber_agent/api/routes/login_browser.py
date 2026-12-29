"""Same-origin operator access to the account bound to a project takeover."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator

from cyber_agent.api.dependencies import services

Services = Annotated[object, Depends(services)]
router = APIRouter(prefix="/api/login-browser", tags=["login-browser"])


def same_origin(request: Request):
    origin = request.headers.get("origin")
    if request.headers.get("sec-fetch-site") == "cross-site" or (
        origin and origin.rstrip("/") != str(request.base_url).rstrip("/")
    ):
        raise HTTPException(403, "仅允许从当前工作台页面操作登录浏览器")


class HumanBrowserAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal[
        "navigate", "click", "drag", "type", "press", "scroll", "done", "dismiss", "cancel",
        "no_account", "publish_identity",
    ]
    x: float = Field(default=0, ge=0, le=4000)
    y: float = Field(default=0, ge=0, le=4000)
    end_x: float = Field(default=0, ge=0, le=4000)
    end_y: float = Field(default=0, ge=0, le=4000)
    text: str = Field(default="", max_length=2000, repr=False)
    delta: float = Field(default=0, ge=-20000, le=20000)

    @model_validator(mode="after")
    def validate_navigation(self):
        if self.action == "navigate":
            url = HttpUrl(self.text)
            if url.username or url.password:
                raise ValueError("登录页面地址不能包含账号或密码")
        return self


@router.get("")
def sessions(request: Request, container: Services):
    from cyber_agent.api.routes.project_login import visible_sessions

    same_origin(request)
    return visible_sessions(container)


@router.get("/{session_id}/screenshot")
def screenshot(session_id: str, request: Request, container: Services):
    from cyber_agent.api.routes.project_login import session_screenshot

    same_origin(request)
    return session_screenshot(container, session_id)


@router.get("/{session_id}")
def session(session_id: str, request: Request, response: Response, container: Services):
    from cyber_agent.api.routes.project_login import session_state

    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    return session_state(container, session_id)


@router.post("/{session_id}/human")
def takeover(
    session_id: str, body: HumanBrowserAction, request: Request, container: Services
):
    from cyber_agent.api.routes.project_login import apply_human_action

    same_origin(request)
    return apply_human_action(container, session_id, body)
