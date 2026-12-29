"""Project-scoped runtime login assistance, separate from account administration."""

import ipaddress
import json
import re
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes.login_browser import HumanBrowserAction, same_origin
from cyber_agent.core import login_requests
from cyber_agent.core.errors import ResourceExpired, ResourceMissing
from cyber_agent.core.project_browser import browsers as project_browsers
from cyber_agent.core.projects.models import ProjectNotFound
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.models import TERMINAL_STATUSES
from cyber_agent.core.runs.repository import RunNotFound, get_run, list_runs
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import browser_policy, login_availability
from cyber_agent.scenarios.investigation.origin import normalize_origin

router = APIRouter(prefix="/api/projects/{project_id}/login", tags=["project-login"])
Services = Annotated[object, Depends(services)]


class LoginAvailability(BaseModel):
    model_config = ConfigDict(extra="forbid")
    available: bool = Field(strict=True)
    # Allowing a retry for one skipped site; without it the whole project retries.
    site: str | None = Field(default=None, min_length=1, max_length=2048)
    session_id: str | None = Field(default=None, min_length=1, max_length=64)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)


def project_for_session(container, session_id, project_id=None):
    session = project_browsers.get_session(session_id)
    with container.database.connection() as conn:
        owner = (
            session.project_id
            if session.proactive
            else get_run(conn, session.run_id).project_id
        )
        project = get_project(conn, owner)
        project.require_capability("fact_graph")
    if project_id is not None and project.id != project_id:
        raise HTTPException(404, "本项目没有此登录会话")
    return project


def visible_sessions(container, project_id=None):
    # Prefix parsing is a UI convenience, never the ownership boundary.
    result = []
    for session in project_browsers.list_sessions():
        try:
            with container.database.connection() as conn:
                if session["proactive"]:
                    run = None
                    owner = session["project_id"]
                else:
                    run = get_run(conn, session["run_id"])
                    owner = run.project_id
                get_project(conn, owner)
        except (RunNotFound, ProjectNotFound):
            continue
        if run and run.status in TERMINAL_STATUSES:
            continue
        if project_id is None or owner == project_id:
            result.append(session)
    return result


@router.get("")
def runtime_login(
    project_id: str, request: Request, response: Response, container: Services
):
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("fact_graph")
        current = login_availability.decision(conn, project.id)
        skipped = login_availability.skipped_sites(conn, project.id)
        accounts = (
            login_availability.expected_accounts(conn, project.id)
            if "project_browser" in project.capabilities
            else []
        )
    return {
        **current,
        "skipped_sites": skipped,
        "can_prepare": bool(accounts),
        "accounts": accounts,
        "sessions": visible_sessions(container, project.id),
    }


_GQL_TRIPLE_STR = re.compile(r'"""[\s\S]*?"""')
_GQL_STR = re.compile(r'"(?:\\.|[^"\\])*"')
_GQL_COMMENT = re.compile(r"#[^\r\n]*")
_GQL_MUTATION = re.compile(r"\b(?:mutation|subscription)\b", re.IGNORECASE)


def _is_readonly_graphql(query: str) -> bool:
    if not query.strip():
        return False
    stripped = _GQL_COMMENT.sub("", _GQL_STR.sub('""', _GQL_TRIPLE_STR.sub('""', query)))
    return not _GQL_MUTATION.search(stripped) and "{" in stripped and "}" in stripped


class IdentityBearer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    storage: Literal["local", "session"]
    key: str = Field(min_length=1, max_length=256)


class IdentityBaseline(BaseModel):
    """Server-side shape of the publish_identity payload; any mismatch is a 422."""

    model_config = ConfigDict(extra="forbid")
    kind: Literal["json_pointer", "html_text", "graphql_post"] = "json_pointer"
    url: str = Field(max_length=2048)
    pointer: str | None = Field(default=None, min_length=1, max_length=256, pattern=r"^/")
    expected: str = Field(min_length=1, max_length=256)
    query: str | None = Field(default=None, min_length=1, max_length=4096)
    variables: dict[str, Any] | None = None
    role_pointer: str | None = Field(default=None, min_length=1, max_length=256, pattern=r"^/")
    expected_role: str | None = Field(default=None, min_length=1, max_length=256)
    bearer: IdentityBearer | None = None

    @model_validator(mode="after")
    def validate_probe_shape(self):
        if self.kind == "html_text":
            if self.pointer is not None or self.role_pointer is not None:
                raise ValueError("html_text baseline does not use JSON pointers")
        elif self.pointer is None:
            raise ValueError("pointer is required for JSON and GraphQL baselines")
        if self.kind == "graphql_post":
            if self.query is None or not _is_readonly_graphql(self.query):
                raise ValueError("graphql_post requires a read-only GraphQL query")
            if self.variables is not None and len(json.dumps(self.variables)) > 4096:
                raise ValueError("graphql_post variables exceed size limit")
        elif self.query is not None or self.variables is not None:
            raise ValueError("query and variables apply only to graphql_post")
        if self.expected_role is not None:
            if self.kind != "html_text" and self.role_pointer is None:
                raise ValueError("role_pointer is required when expected_role is set")
        elif self.role_pointer is not None:
            raise ValueError("expected_role is required when role_pointer is set")
        return self


def _site_in_project_scope(conn, project_id: str, account: str, site: str, entry_site: str) -> bool:
    if site in browser_policy.project_identity_sites(conn, project_id, entry_site, [account]):
        return True
    if entry_site.startswith("https://") and not site.startswith("https://"):
        return False
    from cyber_agent.scenarios.investigation.assets import intercept
    from cyber_agent.scenarios.investigation.assets import scope as asset_scope

    host = (urlsplit(site).hostname or "").lower()
    if not host:
        return False
    if intercept.blocked_hosts(conn, [host]):
        return False
    try:
        ipaddress.ip_address(host)
        host_kind = "ip"
    except ValueError:
        host_kind = "domain"
    declarations = asset_scope.load_declarations(conn, project_id)
    return (
        asset_scope.judge_host(host_kind, host, {**declarations, "entry_host": None})
        == asset_scope.IN_SCOPE
    )


class PrepareLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account: Literal["A", "B"]


@router.post("/prepare")
def prepare(project_id: str, body: PrepareLogin, request: Request, container: Services):
    same_origin(request)
    # Check under the project lock; the Dispatcher call may take a minute and
    # must not block scheduling, live tools and callbacks on this lock stripe.
    with container.projects.locks.for_project(project_id):
        with container.database.connection() as conn:
            project = get_project(conn, project_id)
            project.require_capability("project_browser")
            state = (
                conn.execute(
                    select(t.investigation_projects).where(
                        t.investigation_projects.c.project_id == project_id
                    )
                )
                .mappings()
                .one()
            )
            if login_availability.unavailable(
                conn, project_id, login_availability.entry_site(conn, project_id)
            ):
                raise HTTPException(409, "请先在项目页允许重试登录")
            if body.account not in login_availability.expected_accounts(conn, project_id):
                raise HTTPException(409, f"本项目创建时未提供账号 {body.account}")
            runtime = browser_policy.pinned_runtime(project_id, state)
            entry = conn.scalar(
                select(t.investigation_dast_entries.c.entry_url).where(
                    t.investigation_dast_entries.c.project_id == project_id
                )
            )
        session = project_browsers.begin_prepare(
            container.scenarios.get(project.project_type).config,
            project_id,
            body.account,
            runtime.model_dump(mode="json"),
            entry,
        )
    return project_browsers.prepare_rpc(session)


def session_site(conn, project_id, session_id):
    """Site a session's login request is about; the entry site when it named none."""
    try:
        site = project_browsers.get_session(session_id).expected_site if session_id else None
    except (ResourceMissing, ResourceExpired):
        site = None
    return site or login_availability.entry_site(conn, project_id)


def change_availability(container, project_id, body):
    if not body.available and not (body.session_id or body.request_id):
        raise HTTPException(422, "跳过登录需要本项目的 session_id 或 request_id")
    pending = []
    try:
        site = normalize_origin(body.site) if body.site and body.available else None
    except ValueError:
        raise HTTPException(422, "站点地址无效") from None
    with container.projects.mutation(project_id, capability="fact_graph") as (
        conn,
        project,
    ):
        if not body.available:
            request_id = body.request_id
            if body.session_id:
                session = project_browsers.get_session(body.session_id)
                owner_id = (
                    session.project_id
                    if session.proactive
                    else get_run(conn, session.run_id).project_id
                )
                if owner_id != project.id:
                    raise HTTPException(404, "本项目没有此登录会话")
                if request_id and request_id != session.request_id:
                    raise HTTPException(409, "请求与登录会话不一致")
                request_id = session.request_id
            if not request_id:
                raise HTTPException(409, "此会话没有待处理的人工登录请求")
            item = login_requests.status(request_id)
            run_ids = {run.run_id for run in list_runs(conn, project.id)}
            run_ids.update(
                s["run_id"]
                for s in project_browsers.list_sessions()
                if s["proactive"] and s["project_id"] == project.id
            )
            if item["run_id"] not in run_ids:
                raise HTTPException(404, "本项目没有此登录请求")
            if not item["pending"]:
                raise HTTPException(409, "人工登录请求已结束")
            # The decision is about this request's site: other sites keep trying.
            site = session_site(conn, project.id, item["session_id"])
            pending = [
                other
                for other in login_requests.for_runs(run_ids, include_inactive=True)
                if session_site(conn, project.id, other["session_id"]) == site
            ]
        current = login_availability.record_decision(
            conn, project.id, body.available, site
        )
    # The user decision must commit before mutating process-local browser waits.
    for item in pending:
        try:
            login_requests.cancel(
                item["request_id"],
                run_id=item["run_id"],
                attempt=item["attempt"],
                reason=login_availability.NO_ACCOUNT,
            )
        except ResourceMissing:
            pass
        if item["session_id"]:
            project_browsers.close(
                item["session_id"], run_id=item["run_id"], attempt=item["attempt"]
            )
    return {**current, "handed_back": False}


@router.post("/availability")
def availability(
    project_id: str, body: LoginAvailability, request: Request, container: Services
):
    same_origin(request)
    return change_availability(container, project_id, body)


@router.get("/{session_id}/screenshot")
def screenshot(project_id: str, session_id: str, request: Request, container: Services):
    same_origin(request)
    return session_screenshot(container, session_id, project_id)


def session_screenshot(container, session_id, project_id=None):
    project_for_session(container, session_id, project_id)
    return project_browsers.screenshot(session_id)


def session_state(container, session_id, project_id=None):
    project_for_session(container, session_id, project_id)
    return project_browsers.session_view(session_id)


def apply_human_action(container, session_id, body, *, project_id=None):
    project = project_for_session(container, session_id, project_id)
    if body.action == "dismiss":
        # A broken browser is not a declaration that the project has no account.
        return project_browsers.dismiss(session_id)
    if body.action in {"cancel", "no_account"}:
        return change_availability(
            container,
            project.id,
            LoginAvailability(available=False, session_id=session_id),
        )
    if body.action == "publish_identity":
        try:
            baseline = IdentityBaseline.model_validate(json.loads(body.text))
            site = normalize_origin(baseline.url)
        except (ValueError, TypeError):  # pydantic and origin errors are ValueErrors
            raise HTTPException(422, "身份基线格式无效") from None
        with container.database.connection() as conn:
            session = project_browsers.get_session(session_id)
            if session.account not in login_availability.expected_accounts(conn, project.id):
                raise HTTPException(409, "本项目未配置此账号")
            entry = conn.scalar(select(t.investigation_dast_entries.c.entry_url).where(
                t.investigation_dast_entries.c.project_id == project.id))
            try:
                entry_site = normalize_origin(entry)
            except ValueError:  # no entry row (or an unusable one): nothing to compare to
                raise HTTPException(409, "本项目没有可用的入口站点") from None
            if not _site_in_project_scope(conn, project.id, session.account, site, entry_site):
                raise HTTPException(422, "身份基线站点不在项目授权范围内")
    if body.action == "done":
        # Serialize handback with the user decision: a committed no-account Hint
        # wins even before the process-local request cancellation has completed.
        with container.projects.mutation(project.id, capability="fact_graph") as (
            conn,
            _,
        ):
            session = project_browsers.get_session(session_id)
            if session.request_id and not login_requests.status(session.request_id)["pending"]:
                return project_browsers.begin_handback(session_id)
            skipped = login_availability.unavailable(
                conn, project.id, session_site(conn, project.id, session_id)
            )
            if skipped:
                raise HTTPException(409, skipped["note"])
            pending = project_browsers.begin_handback(session_id)
        if isinstance(pending, dict):
            return pending
        # Browser service RPCs can take a minute. Neither business lock nor transaction
        # may remain held while the browser drains accepted input.
        return project_browsers.complete_handback(pending)
    result = project_browsers.human_action(
        session_id,
        body.action,
        x=body.x,
        y=body.y,
        end_x=body.end_x,
        end_y=body.end_y,
        text=body.text,
        delta=body.delta,
    )
    if body.action == "publish_identity":
        from cyber_agent.scenarios.investigation.dast import identities

        # The browser service holds the captured state; Decide only needs to know it exists.
        with container.database.transaction() as conn:
            identities.record(conn, project.id, session.account, site, result)
    return result


@router.post("/{session_id}/human")
def takeover(
    project_id: str,
    session_id: str,
    body: HumanBrowserAction,
    request: Request,
    container: Services,
):
    same_origin(request)
    return apply_human_action(container, session_id, body, project_id=project_id)
