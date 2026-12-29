import ast
import inspect
import re
import textwrap
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.prompting import (
    load_prompt,
    render_prompt,
)
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

PACKAGE = "cyber_agent.scenarios.investigation"


def test_shared_prompt_resources_preserve_rendering():
    # Values containing placeholder syntax are inserted verbatim, never re-rendered.
    template = "项目数据：\n{context}\n\n用户问题：\n{question}"
    context = '{"x": "{question}"}'
    question = "what is {context}?"
    assert render_prompt(template, {"context": context, "question": question}) == (
        f"项目数据：\n{context}\n\n用户问题：\n{question}"
    )


def test_fact_discipline_uses_the_current_platform_resource():
    platform = load_prompt("platform.md", PACKAGE)
    assert "claim 写简短、可独立核对的断言" in platform
    assert "用 record_fact 的 corrects 撤回原 Fact" in platform
    assert "其他 Fact 由 Decide 用 withdraw_facts 撤回" in platform
    assert "requires_browser" not in platform and "browser_mode" not in platform
    with pytest.raises(FileNotFoundError):
        load_prompt("fact-hygiene.md", PACKAGE)


@pytest.mark.parametrize(
    "scene",
    [
        "dast",
    ],
)
@pytest.mark.parametrize("phase", ["decide", "execute", "execute_conclude"])
def test_stages_use_xml_context_and_closing_task_anchor(scene, phase):
    text = load_prompt(f"{phase}.md", PACKAGE + "." + scene)
    for tag in ("<runtime>", "<origin>", "<goal>", "<graph>", "</graph>"):
        assert tag in text
    assert text.index("</graph>") < text.index("{operator_hints_context}")
    if phase == "decide":
        assert text.index("{operator_hints_context}") < text.index("<current_task>")
    else:
        assert text.index("{graph_yaml}") < text.index("{intent_id}")
        assert text.index("{intent_id}") < text.index("{intent_description}")
        assert "<current_step " in text


def test_template_data_is_not_recursively_interpolated():
    template = '{origin}\n{goal}\n{"literal": true}'
    assert (
        render_prompt(template, {"origin": "data {goal}", "goal": "actual goal"})
        == 'data {goal}\nactual goal\n{"literal": true}'
    )














@pytest.mark.parametrize("phase", ["decide", "execute", "execute_conclude"])
def test_runtime_renders_stored_template_without_hidden_suffixes(monkeypatch, phase):
    from cyber_agent.core.projects.models import ProjectType
    from cyber_agent.scenarios.investigation import scenario as module

    detail = {
        "goals": [{"id": "g001", "description": "goal", "status": "active"}],
        "intents": [{"id": "i001", "goal_id": "g001", "description": "step"}],
        "facts": [],
        "hints": [],
        "subgoals": [],
    }
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    monkeypatch.setattr(module.repo, "detail", Mock(return_value=detail))
    monkeypatch.setattr(module.repo, "pending_triggers", Mock(return_value=[]))
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.fgs.context.products_slice",
        Mock(return_value={}),
    )
    scenario = InvestigationScenario.__new__(InvestigationScenario)
    scenario.binding = DastBinding()
    scenario.project_type = ProjectType.DAST
    scenario.config = SimpleNamespace(project_timeout_seconds=14400)
    # Old projects retain their stored stage body; never append new hidden prose.
    state = {
        "active_goal_id": "g001",
        "origin_description": "scope {goal}",
        "reason_checkpoint_revision": None,
        "prompts_json": {phase: "BODY {origin} END"},
    }
    rendered = scenario._prompt(
        None,
        SimpleNamespace(id="p", capabilities=["asset_inventory"], created_at=utc_now()),
        state,
        phase,
        None if phase == "decide" else detail["intents"][0],
    )
    assert rendered == "BODY scope {goal} END"
    assert scenario.binding.agent_instructions() == (
        load_prompt("platform.md", PACKAGE)
        + "\n\n"
        + load_prompt("AGENTS.md", PACKAGE + ".dast")
    )


@pytest.mark.parametrize(
    "method",
    [
        InvestigationScenario._prompt,
        DastBinding.agent_instructions,
    ],
)
def test_prompt_assembly_contains_no_embedded_chinese_instructions(method):
    tree = ast.parse(textwrap.dedent(inspect.getsource(method)))
    literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    assert not [text for text in literals if re.search(r"[\u4e00-\u9fff]", text)]
