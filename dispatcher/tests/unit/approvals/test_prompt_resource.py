from importlib.resources import files

from agent_dispatcher.approvals.classifier import CLASSIFIER_SYSTEM_PROMPT


def test_classifier_loads_markdown_resource():
    prompt = (
        files("agent_dispatcher.approvals")
        .joinpath("prompts", "approval-classifier.md")
        .read_text(encoding="utf-8")
    )
    assert CLASSIFIER_SYSTEM_PROMPT == prompt
    assert "requires_approval" in prompt
    assert "最近的工具调用与 Agent 推理" in prompt
    assert "可能改动什么具体数据或状态" in prompt
