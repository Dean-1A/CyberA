import pytest
from dispatcher_contracts import PromptSpec, canonical_sha256
from pydantic import ValidationError


def test_legacy_prompt_serialization_and_hash_are_unchanged():
    legacy = {"text": "stage instructions"}
    prompt = PromptSpec.model_validate(legacy)
    assert prompt.agents_md is None
    assert prompt.model_dump(mode="json") == legacy
    assert canonical_sha256(prompt) == canonical_sha256(legacy)


def test_agent_instructions_are_separate_and_roundtrip():
    prompt = PromptSpec(text="Explore this entry", agents_md="# DAST 规则\n只读分析")
    assert PromptSpec.model_validate_json(prompt.model_dump_json()) == prompt
    assert prompt.model_dump()["agents_md"] == "# DAST 规则\n只读分析"
    assert canonical_sha256(prompt) != canonical_sha256({"text": prompt.text})


@pytest.mark.parametrize("value", ["", "x" * 131_073])
def test_agent_instructions_are_bounded(value):
    with pytest.raises(ValidationError):
        PromptSpec(text="stage", agents_md=value)
