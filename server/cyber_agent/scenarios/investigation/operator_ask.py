"""ask_operator: an attended project's Execute asks its operator for what no
tool can settle, an OTP for a non-browser API or a decision on a business or
authorization boundary, and the Run waits for the answer.

Exposed only when the project has the operator_questions capability and its
operator_attended setting is on; the Dispatcher waits on it like a browser
login handoff (kind operator_question, oreq- ids, core.operator_requests).
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from cyber_agent.core import operator_requests
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import settings
from cyber_agent.scenarios.investigation.fgs.kinds import EXECUTE_KINDS
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.prompting import load_prompt, tool_description

NAME = "ask_operator"
PACKAGE = "cyber_agent.scenarios.investigation"


class AskOperatorArguments(StrictModel):
    kind: Literal["otp", "decision"] = Field(
        description=(
            "otp：非浏览器接口所需一次性验证码/2FA/令牌；"
            "decision：需人工确认的业务或授权边界决策"
        )
    )
    question: str = Field(
        min_length=4,
        max_length=2000,
        description="向操作员提出的具体、可立即回答的问题；说明卡点与所需回复格式",
    )


def attended(conn, project) -> bool:
    """Someone answers this project's questions right now."""
    return (
        conn is not None
        and "operator_questions" in project.capabilities
        and settings.load(conn, project)["operator_attended"]
    )


def exposed(conn, project, kind) -> bool:
    return kind in EXECUTE_KINDS and attended(conn, project)


def tool_spec() -> dict:
    return {
        "name": NAME,
        "description": tool_description(NAME),
        "input_schema": AskOperatorArguments.model_json_schema(),
    }


def prompt_section(conn, project, kind) -> str:
    """Execute guidance that continues the human-handoff rule of the stage
    template, rendered only where the tool is exposed."""
    if not exposed(conn, project, kind):
        return ""
    return " " + load_prompt("operator_attended.md", PACKAGE).strip()


def handle_live_tool(conn, project, run, invocation):
    if invocation.tool_name != NAME:
        return None
    if run.task_kind not in EXECUTE_KINDS:
        raise repo.SolvingConflict("only Execute may call ask_operator")
    # A Run drafted while the project was attended may still list the tool.
    if not attended(conn, project):
        raise repo.SolvingConflict("project is unattended: no operator answers ask_operator")
    args = AskOperatorArguments.model_validate(invocation.arguments)
    created = operator_requests.create(
        project.id, run.run_id, invocation.attempt, run.work_ref, args.kind, args.question
    )
    if created["pending"]:
        created["_dispatcher_wait"] = {
            "kind": "operator_question",
            "request_id": created["request_id"],
            "run_id": run.run_id,
            "attempt": invocation.attempt,
            "expires_at": created["expires_at"],
            "poll_after_seconds": 2,
        }
    return created
