from datetime import datetime, timezone
from pathlib import Path

import pytest
from dispatcher_contracts import (
    TERMINAL_RUN_STATUSES,
    AgentBudget,
    AgentRunSpecV1,
    AttemptStatus,
    BudgetUsage,
    ExecutionPolicy,
    LiveToolCall,
    RunEvent,
    RunStatus,
    canonical_sha256,
)
from pydantic import ValidationError
from test_models import sample_spec


@pytest.mark.parametrize(
    "seconds,turns", [(None, None), (1200, None), (None, 100), (1200, 100)]
)
def test_independent_limits_roundtrip(seconds, turns):
    budget = AgentBudget(max_seconds=seconds, max_turns=turns)
    policy = ExecutionPolicy(agent_budget=budget)
    restored = ExecutionPolicy.model_validate_json(policy.model_dump_json())
    assert restored.agent_budget.model_dump() == {
        "max_seconds": seconds,
        "max_turns": turns,
    }


@pytest.mark.parametrize("field", ["max_seconds", "max_turns"])
@pytest.mark.parametrize("invalid", [0, -1, 1.5, True, "20", ""])
def test_invalid_budget_rejected(field, invalid):
    with pytest.raises(ValidationError):
        AgentBudget(**{field: invalid})


def test_frozen_spec_hash_is_unchanged():
    # Stored Runs are matched by canonical hash: optional fields left at their
    # defaults must keep being omitted, so this frozen hash never changes.
    spec = sample_spec()
    spec.execution.healthcheck_timeout_seconds = 20
    frozen = (
        (Path(__file__).parent / "fixtures" / "historical_agent_run_spec.sha256")
        .read_text()
        .strip()
    )
    assert canonical_sha256(spec) == frozen
    assert "agent_budget" not in spec.model_dump()["execution"]
    assert "settlement" not in spec.model_dump()["execution"]
    assert "live_tools" not in spec.model_dump()
    assert canonical_sha256(
        AgentRunSpecV1.model_validate_json(spec.model_dump_json())
    ) == canonical_sha256(spec)


def test_explicit_unlimited_is_not_erased():
    policy = ExecutionPolicy(agent_budget=AgentBudget())
    assert policy.model_dump()["agent_budget"] == {
        "max_seconds": None,
        "max_turns": None,
    }
    assert ExecutionPolicy(settlement=True).model_dump()["settlement"] is True


def test_runtime_timeout_cannot_silently_preempt_agent_budget():
    with pytest.raises(ValidationError, match="hard timeout"):
        ExecutionPolicy(timeout_seconds=60, agent_budget=AgentBudget(max_seconds=60))
    ExecutionPolicy(timeout_seconds=65, agent_budget=AgentBudget(max_seconds=60))


def test_yield_is_a_terminal_execution_not_a_failure():
    assert RunStatus.YIELDED in TERMINAL_RUN_STATUSES
    assert AttemptStatus.YIELDED.value == "yielded"
    assert BudgetUsage(yield_reason="max_turns").yield_reason.value == "max_turns"
    assert RunStatus.RUNNING not in TERMINAL_RUN_STATUSES


def test_turn_membership_is_optional_for_history():
    old = RunEvent(seq=0, kind="think", recorded_at=datetime.now(timezone.utc))
    assert old.turn_index is None
    assert old.model_copy(update={"turn_index": 2}).turn_index == 2


def test_live_tool_call_roundtrip():
    call = LiveToolCall(
        attempt=1,
        tool_call_id="call_1",
        tool_name="record_fact",
        arguments={"fact": {"claim": "confirmed"}},
    )
    assert LiveToolCall.model_validate_json(call.model_dump_json()) == call


@pytest.mark.parametrize(
    "arguments", [{"text": "x" * 160_001}, {"value": float("nan")}]
)
def test_live_tool_arguments_are_bounded_json(arguments):
    with pytest.raises(ValidationError):
        LiveToolCall(
            attempt=1,
            tool_call_id="call_1",
            tool_name="record_fact",
            arguments=arguments,
        )


def test_live_tool_cannot_shadow_final_result_tool():
    payload = sample_spec().model_dump()
    payload["live_tools"] = [payload["result_tools"][0]]
    with pytest.raises(ValidationError, match="tool names must be unique"):
        AgentRunSpecV1.model_validate(payload)
