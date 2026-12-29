from __future__ import annotations

import pytest
from dispatcher_contracts import (
    AgentRunSpecV1,
    CorrelationMetadata,
    PromptSpec,
    ResultToolSpec,
    RuntimeKind,
    RuntimeSpec,
    canonical_sha256,
)
from pydantic import ValidationError


def sample_spec() -> AgentRunSpecV1:
    prompt = "Inspect the assigned work item and submit one result."
    return AgentRunSpecV1(
        run_id="proj_001/execute/i001",
        correlation=CorrelationMetadata(
            project_id="proj_001",
            scenario="dast",
            work_item_id="i001",
            task_kind="execute",
        ),
        worker_profile="pi-primary",
        llm_model_id="test-model",
        runtime=RuntimeSpec(
            kind=RuntimeKind.DOCKER,
            profile="dast-project-browser",
            environment_key="cyber-agent/proj_001",
        ),
        prompt=PromptSpec(text=prompt),
        result_tools=[
            ResultToolSpec(
                name="submit_result",
                input_schema={
                    "type": "object",
                    "properties": {"fact": {"type": "object"}},
                    "required": ["fact"],
                    "additionalProperties": False,
                },
            )
        ],
        approval_profile="dast",
    )


def test_run_spec_is_strict_and_hash_is_stable() -> None:
    spec = sample_spec()
    restored = AgentRunSpecV1.model_validate_json(spec.model_dump_json())
    assert canonical_sha256(restored) == canonical_sha256(spec)
    with pytest.raises(ValidationError):
        AgentRunSpecV1.model_validate({**spec.model_dump(), "business_graph": {}})


def test_prompt_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        PromptSpec.model_validate({"text": "hello", "content_sha256": "0" * 64})


def test_resume_session_from_cannot_refer_to_self() -> None:
    spec = sample_spec()
    with pytest.raises(ValidationError):
        AgentRunSpecV1.model_validate(
            {**spec.model_dump(), "resume_session_from": spec.run_id}
        )


def test_approval_models_are_optional_ordered_and_hash_stable():
    spec = sample_spec()
    # An empty pool is omitted, so existing frozen Run hashes stay unchanged.
    assert "approval_model_ids" not in spec.model_dump(mode="json")
    pooled = spec.model_copy(update={"approval_model_ids": ["model-b", "model-a"]})
    restored = AgentRunSpecV1.model_validate_json(pooled.model_dump_json())
    assert restored.approval_model_ids == ["model-b", "model-a"]
    for invalid in (
        {"approval_model_ids": ["model-a", "model-a"]},
        {"approval_model_ids": ["model-a"], "approval_profile": None},
    ):
        with pytest.raises(ValidationError):
            AgentRunSpecV1.model_validate({**spec.model_dump(), **invalid})


