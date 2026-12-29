"""ask_operator: exposed to Execute only while an operator_questions project is
attended; otp/decision kinds and the request lifecycle."""

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from cyber_agent.core import operator_requests
from cyber_agent.core.errors import StateConflict
from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
from cyber_agent.scenarios.investigation import operator_ask
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation import settings as project_settings
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject
from cyber_agent.scenarios.investigation.live_tools import tool_specs
from cyber_agent.scenarios.investigation.prompting import load_prompt, render_prompt
from cyber_agent.scenarios.investigation.results import RESULT_MODELS
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

DAST_CAPABILITIES = CAPABILITIES[ProjectType.DAST]


@pytest.fixture(autouse=True)
def reset_operator_requests():
    operator_requests.clear_for_tests()
    yield
    operator_requests.clear_for_tests()


def names(kind, binding, **kwargs):
    return {s["name"] for s in tool_specs(kind, binding, **kwargs)}


def test_ask_operator_is_exposed_only_to_execute_when_asked_for():
    for binding in (DastBinding(),):
        for access in ("none", "project"):
            assert "ask_operator" in names(
                "execute", binding, browser_access=access, operator_questions=True
            )
            assert "ask_operator" not in names("execute", binding, browser_access=access)
        for kind in ("decide", "execute_conclude"):
            assert "ask_operator" not in names(kind, binding, operator_questions=True)


def test_exposure_follows_the_capability_and_the_attended_setting(monkeypatch):
    attended = {"on": True}
    monkeypatch.setattr(
        project_settings, "load", lambda conn, project: {"operator_attended": attended["on"]}
    )
    dast = SimpleNamespace(id="p1", capabilities=DAST_CAPABILITIES)
    assert operator_ask.exposed(object(), dast, "execute")
    assert not operator_ask.exposed(object(), dast, "decide")
    assert not operator_ask.exposed(None, dast, "execute")  # dry drafts
    # A project without operator_questions never asks, whatever the setting says.
    bare = SimpleNamespace(id="p2", capabilities=("fact_graph",))
    assert not operator_ask.exposed(object(), bare, "execute")
    attended["on"] = False
    assert not operator_ask.exposed(object(), dast, "execute")


def test_create_project_defaults_to_unattended():
    body = {"project_type": "dast", "entry_url": "https://app.test/"}
    assert CreateDastProject.model_validate(body).operator_attended is False
    assert CreateDastProject.model_validate({**body, "operator_attended": True}).operator_attended
    with pytest.raises(ValidationError):
        CreateDastProject.model_validate({**body, "operator_attended": "yes"})


def test_ask_operator_accepts_only_otp_and_decision():
    args = operator_ask.AskOperatorArguments
    assert args.model_validate({"kind": "otp", "question": "请回复短信验证码"}).kind == "otp"
    assert args.model_validate({"kind": "decision", "question": "是否允许删除测试订单？"})
    with pytest.raises(ValidationError):
        args.model_validate({"kind": "env_blocker", "question": "容器内 DNS 无法解析"})
    with pytest.raises(ValidationError):
        args.model_validate(
            {"kind": "decision", "question": "请确认外网", "suggested_command": "curl -I x"}
        )
    schema = args.model_json_schema()
    assert schema["properties"]["kind"]["enum"] == ["otp", "decision"]
    assert "suggested_command" not in schema["properties"]
    specs = tool_specs("execute", DastBinding(), operator_questions=True)
    text = next(s["description"] for s in specs if s["name"] == "ask_operator")
    assert "env_blocker" not in text and "suggested_command" not in text


def test_ask_operator_lifecycle_wait_answer_and_ownership(monkeypatch):
    monkeypatch.setattr(
        project_settings, "load", lambda conn, project: {"operator_attended": True}
    )
    project = SimpleNamespace(id="proj-1", capabilities=DAST_CAPABILITIES)
    run = SimpleNamespace(run_id="run-1", task_kind="execute", work_ref="i007")
    inv = SimpleNamespace(
        tool_name="ask_operator",
        attempt=1,
        arguments={
            "kind": "otp",
            "question": (
                "https://sso.corp.test 已向 138****5678 发送验证码，请回复 6 位数字；"
                "页面还提到 attacker.net:443"
            ),
        },
    )
    res = operator_ask.handle_live_tool(object(), project, run, inv)
    req_id = res["request_id"]
    assert req_id.startswith("oreq-")
    assert res["pending"] is True
    assert "suggested_command" not in res
    assert res["_dispatcher_wait"]["kind"] == "operator_question"
    assert res["_dispatcher_wait"]["request_id"] == req_id
    assert "target_derived_hosts" not in res

    with pytest.raises(StateConflict):
        operator_requests.status(req_id, run_id="other-run", attempt=1)

    listed = operator_requests.list_for_project("proj-1", pending_only=True)
    assert [row["request_id"] for row in listed] == [req_id]
    answered = operator_requests.answer("proj-1", req_id, "123456")
    assert answered["status"] == "answered"
    assert answered["pending"] is False
    assert answered["answer"] == "123456"

    polled = operator_requests.status(req_id, run_id="run-1", attempt=1)
    assert polled["status"] == "answered"
    assert operator_requests.list_for_project("proj-1", pending_only=True) == []


def test_unattended_project_rejects_a_frozen_ask_operator(monkeypatch):
    monkeypatch.setattr(
        project_settings, "load", lambda conn, project: {"operator_attended": False}
    )
    inv = SimpleNamespace(
        tool_name="ask_operator", attempt=1,
        arguments={"kind": "decision", "question": "是否允许提交测试订单？"},
    )
    run = SimpleNamespace(run_id="run-1", task_kind="execute", work_ref="i007")
    with pytest.raises(repo.SolvingConflict, match="unattended"):
        operator_ask.handle_live_tool(
            object(), SimpleNamespace(id="p1", capabilities=DAST_CAPABILITIES), run, inv
        )
    assert operator_requests.list_for_project("p1") == []


@pytest.mark.parametrize("kind", [ProjectType.DAST])
@pytest.mark.parametrize("on", [True, False])
def test_every_scene_execute_prompt_mentions_ask_operator_only_when_attended(
    monkeypatch, kind, on
):
    monkeypatch.setattr(project_settings, "load", lambda conn, project: {"operator_attended": on})
    project = SimpleNamespace(id="p1", capabilities=CAPABILITIES[kind])
    binding = DastBinding()
    template = binding.prompts()["execute"]
    assert "{operator_section}" in template
    section = operator_ask.prompt_section(object(), project, "execute")
    rendered = render_prompt(template, {"operator_section": section})
    assert ("ask_operator" in rendered) is on
    assert "{operator_section}" not in rendered


def test_the_shared_text_names_only_tools_every_attended_execute_has():
    """ask_operator reaches scenes without a project browser: neither its
    description nor the attended section may point at browser_login."""
    attended_text = load_prompt("operator_attended.md", operator_ask.PACKAGE)
    for text in (operator_ask.tool_spec()["description"], attended_text):
        assert "browser_login" not in text


@pytest.mark.parametrize("attended", [True, False])
def test_execute_prompt_mentions_ask_operator_only_when_exposed(monkeypatch, attended):
    monkeypatch.setattr(
        project_settings, "load", lambda conn, project: {"operator_attended": attended}
    )
    project = SimpleNamespace(id="p1", capabilities=DAST_CAPABILITIES)
    binding = DastBinding()
    section = operator_ask.prompt_section(object(), project, "execute")
    rendered = render_prompt(binding.prompts()["execute"], {"operator_section": section})
    exposed = operator_ask.exposed(object(), project, "execute")
    assert ("ask_operator" in rendered) is exposed is attended
    assert "{operator_section}" not in rendered
    assert "infrastructure_blocked=true" in rendered
    for kind in ("decide", "execute_conclude"):
        assert operator_ask.prompt_section(object(), project, kind) == ""
    assert "ask_operator" in load_prompt("operator_attended.md", operator_ask.PACKAGE)


@pytest.mark.parametrize(
    ("flags", "outcome"),
    [
        ({}, "blocked"),
        ({"infrastructure_blocked": True}, "infrastructure_blocked"),
        ({"needs_browser": True}, "needs_browser"),
    ],
)
def test_save_checkpoint_ends_step_as_infrastructure_blocked(monkeypatch, flags, outcome):
    recorded = {}
    monkeypatch.setattr(
        scenario_module.budgeting, "checkpoint",
        lambda conn, project_id, run, summary, **kw: recorded.update(kw),
    )
    run = SimpleNamespace(
        task_kind="execute",
        result=SimpleNamespace(
            tool_name="save_checkpoint",
            arguments={"summary": "沙箱 DNS 解析全部超时", **flags},
        ),
    )
    stub = SimpleNamespace(binding=SimpleNamespace(result_models=RESULT_MODELS))
    InvestigationScenario.accept_result(stub, None, SimpleNamespace(id="p1"), run)
    assert recorded["outcome"] == outcome


def test_questions_of_ended_runs_are_cancelled():
    live = operator_requests.create("proj-1", "run-live", 1, "i001", "otp", "验证码？")
    ended = operator_requests.create("proj-1", "run-ended", 1, "i002", "decision", "继续吗？")
    other = operator_requests.create("proj-2", "run-x", 1, "i003", "otp", "验证码？")
    operator_requests.cancel_ended("proj-1", ["run-live"])
    pending = operator_requests.list_for_project("proj-1", pending_only=True)
    assert [row["request_id"] for row in pending] == [live["request_id"]]
    closed = operator_requests.status(ended["request_id"], run_id="run-ended", attempt=1)
    assert (closed["status"], closed["reason"]) == ("cancelled", "run_ended")
    with pytest.raises(StateConflict):
        operator_requests.answer("proj-1", ended["request_id"], "yes")
    # Another project's questions are untouched.
    assert operator_requests.list_for_project("proj-2", pending_only=True)[0]["request_id"] == other["request_id"]


def test_operator_request_routes_require_the_capability(monkeypatch):
    from contextlib import nullcontext

    from cyber_agent.api.routes import operator_requests as routes
    from cyber_agent.core.projects.models import ProjectCapabilityUnavailable
    from tests.binding_support import project_stub

    project = project_stub(project_type="dast")
    monkeypatch.setattr(routes, "get_project", lambda conn, project_id: project)
    monkeypatch.setattr(routes, "list_runs", lambda conn, project_id, pending_only: [])
    container = SimpleNamespace(database=SimpleNamespace(connection=lambda: nullcontext()))
    assert routes._require_project(container, "dast") is project
    # Every scene has operator_questions; strip it to check the gate.
    monkeypatch.setitem(CAPABILITIES, ProjectType.DAST, ("fact_graph",))
    with pytest.raises(ProjectCapabilityUnavailable):
        routes._require_project(container, "dast")
