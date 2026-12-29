"""DAST login assistance on the project's already-owned Worker page.

The Worker keeps a page for each project account. A human takes over its page
to log in (SSO/CAPTCHA included) and hands it back. No cookies are exported.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field
from sqlalchemy import select

from cyber_agent.core import login_requests
from cyber_agent.core.errors import StateConflict
from cyber_agent.core.project_browser import browsers
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.core.runs.repository import get_run
from cyber_agent.persistence.tables import investigation_dast_entries
from cyber_agent.scenarios.investigation.dast import accounts as project_accounts
from cyber_agent.scenarios.investigation.login_availability import (
    account_missing,
    entry_site,
    expected_accounts,
    unavailable,
)
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.prompting import tool_description


def finish_project_handback(database, locks, session, receipt, manager):
    """Commit a confirmed handback under the same short lock as account decisions."""
    with locks.for_project(session.project_id):
        with database.connection() as conn:
            project = get_project(conn, session.project_id)
            project.require_capability("fact_graph")
            if not session.proactive:
                run = get_run(conn, session.run_id)
                if run.project_id != project.id:
                    raise StateConflict("本项目没有此登录会话")
            skipped = unavailable(
                conn, project.id, session.expected_site or entry_site(conn, project.id)
            )
        if skipped:
            login_requests.cancel(
                session.request_id,
                run_id=session.run_id,
                attempt=session.attempt,
                reason="operator_no_account",
            )
        return manager.finish_handback(session, receipt)


def _publish_request(request, registry, *, before_activate=None):
    from cyber_agent.scenarios.investigation.live_tools import defer_effect

    if request.pop("created", False):
        request_id = request["request_id"]

        def publish():
            if before_activate is not None:
                before_activate()
            registry.activate(request_id)

        defer_effect(publish, lambda: registry.discard(request_id))
    return request


def _human_wait_receipt(request):
    if request["status"] == "pending":
        request["_dispatcher_wait"] = {
            "kind": "human_login",
            "request_id": request["request_id"],
            "run_id": request["run_id"],
            "attempt": request["attempt"],
            "expires_at": request["expires_at"],
            "poll_after_seconds": 2,
        }
    return request


class ProjectLoginArguments(StrictModel):
    action: Literal["request_credential", "account"]
    account: Literal["A", "B"] = "A"
    site: str | None = Field(default=None, max_length=2048)
    text: str = Field(
        default="请在当前浏览器页面完成登录", min_length=1, max_length=2000
    )


def tool_spec():
    return {
        "name": "browser_login",
        "description": tool_description("project_browser_login"),
        "input_schema": ProjectLoginArguments.model_json_schema(),
    }


def live_tool_specs(kind):
    # live_tools keeps it only for Execute Runs that hold the project browser.
    return [tool_spec()] if kind == "execute" else []


def handle_live_tool(conn, project, run, invocation, scenario):
    if invocation.tool_name != "browser_login":
        return None
    execution = getattr(getattr(run, "spec", None), "execution", None)
    if execution is None or execution.browser_access != "project":
        raise StateConflict("此 Run 未持有项目浏览器，不能请求人工登录")
    return request_takeover(conn, project, run, invocation, scenario.config)


def request_takeover(conn, project, run, invocation, config):
    from cyber_agent.scenarios.investigation.origin import normalize_origin

    args = ProjectLoginArguments.model_validate(invocation.arguments)
    policy = getattr(getattr(getattr(run, "spec", None), "execution", None), "identity_sessions", None)
    if policy is not None and args.account not in policy.accounts:
        raise StateConflict(f"本 Step 仅授权使用测试账号 {policy.accounts or '无'}，不能访问账号 {args.account}")
    site = normalize_origin(args.site) if args.site else None
    # A request that names no site is about the entry site; reading account
    # settings is not a request.
    skipped = unavailable(
        conn, project.id,
        site if args.action == "account" else site or entry_site(conn, project.id),
    )
    if skipped:
        return skipped
    if args.account not in expected_accounts(conn, project.id):
        return account_missing(args.account)
    if args.action == "account":
        value = project_accounts.load(conn, project.id, args.account)
        # The full address lets the dast-ops-mail-inbox skill pick this account's mail.
        return {**project_accounts.public(value), "mailbox": value.get("email", "")}
    for existing in browsers.list_sessions():
        if (existing["project_id"] == project.id and existing.get("account") == args.account
                and existing.get("human") and existing["run_id"] != run.run_id):
            if not existing.get("proactive") and get_run(conn, existing["run_id"]).status not in PENDING_STATUSES:
                continue  # A stopped old Run no longer owns a usable challenge.
            return {"status": "challenge_pending", "pending": False,
                    "note": "该项目账号已有待处理的人工接管请求；等待用户处理，不重复申请。"}
    session = browsers.ensure(
        config, project.id, run.run_id, invocation.attempt, args.account
    )
    if not session.request_id:
        session.expected_site = site
    entry_url = conn.scalar(
        select(investigation_dast_entries.c.entry_url).where(
            investigation_dast_entries.c.project_id == project.id
        )
    )
    request = browsers.request_human(session, args.text)
    request["account"] = args.account
    return _human_wait_receipt(
        _publish_request(
            request,
            login_requests,
            before_activate=lambda: browsers.activate(
                session, request, entry_url=entry_url
            ),
        )
    )
