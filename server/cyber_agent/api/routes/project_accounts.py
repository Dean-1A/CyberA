"""Masked operator settings and explicit admin-only password reveal/export."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes.login_browser import same_origin
from cyber_agent.api.routes.model_settings import require_admin
from cyber_agent.core.errors import StateConflict
from cyber_agent.core.projects.repository import get_project
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation.dast import accounts as project_accounts
from cyber_agent.scenarios.investigation.login_availability import (
    ACCOUNTS,
    expected_accounts,
)
from cyber_agent.scenarios.investigation.models import StrictModel

router = APIRouter(prefix="/api/projects/{project_id}/accounts", tags=["project-accounts"])
defaults_router = APIRouter(prefix="/api/account-defaults", tags=["account-defaults"])
Services = Annotated[object, Depends(services)]


@defaults_router.get("")
def read_defaults(request: Request, response: Response, container: Services):
    """Masked contacts a new DAST project starts each account with."""
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.database.connection() as conn:
        return {account: project_accounts.masked(project_accounts.load_default(conn, account))
                for account in ACCOUNTS}


@defaults_router.put("/{account}")
def save_default(account: Literal["A", "B"], body: project_accounts.Contacts,
                 request: Request, response: Response, container: Services):
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.database.transaction() as conn:
        return project_accounts.configure_default(conn, account, body)


@defaults_router.delete("/{account}")
def clear_default(account: Literal["A", "B"], request: Request, container: Services):
    same_origin(request)
    with container.database.transaction() as conn:
        project_accounts.remove_default(conn, account)
    return {"configured": False}


def require_account(conn, project_id, account):
    project = get_project(conn, project_id)
    project.require_capability("project_browser")
    if account not in expected_accounts(conn, project_id):
        raise StateConflict("本项目创建时未提供此账号")
    return project


@router.get("/{account}")
def read(project_id: str, account: Literal["A", "B"], request: Request, response: Response, container: Services):
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.database.connection() as conn:
        require_account(conn, project_id, account)
        return project_accounts.public(project_accounts.load(conn, project_id, account))


@router.put("/{account}")
def save(project_id: str, account: Literal["A", "B"], body: project_accounts.AccountSettings,
         request: Request, response: Response, container: Services):
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.projects.mutation(project_id, capability="fact_graph") as (conn, _):
        require_account(conn, project_id, account)
        entry = conn.scalar(select(t.investigation_dast_entries.c.entry_url).where(
            t.investigation_dast_entries.c.project_id == project_id))
        result = project_accounts.configure(conn, project_id, account, body, entry)
        if body.automatic_login:
            from cyber_agent.scenarios.investigation.login_availability import (
                record_decision,
            )
            record_decision(conn, project_id, True)
        return result


@router.delete("/{account}")
def clear(project_id: str, account: Literal["A", "B"], request: Request, container: Services):
    same_origin(request)
    with container.projects.mutation(project_id, capability="fact_graph") as (conn, _):
        require_account(conn, project_id, account)
        project_accounts.remove(conn, project_id, account)
    return {"configured": False}


class PasswordRead(StrictModel):
    confirmed: Literal[True]
    export: bool = Field(default=False, strict=True)
    include_history: bool = Field(default=False, strict=True)


@router.post("/{account}/passwords", dependencies=[Depends(require_admin)])
def passwords(project_id: str, account: Literal["A", "B"], body: PasswordRead,
              request: Request, container: Services):
    same_origin(request)
    with container.database.connection() as conn:
        project = require_account(conn, project_id, account)
        records =project_accounts.password_records(project_accounts.load(conn, project_id, account), body.include_history)
    headers = {"Cache-Control": "no-store, private", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff"}
    if body.export:
        headers["Content-Disposition"] = f'attachment; filename="{project.id}-{account}-passwords.json"'
    return JSONResponse({"project_id": project.id, "account": account, "passwords": records}, headers=headers)
