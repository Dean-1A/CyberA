"""Response formatting does not need a database or a running executor."""

import json
from copy import deepcopy
from datetime import datetime

import pytest
from dispatcher_contracts import BudgetUsage, canonical_sha256

from agent_dispatcher.runs.views import event_view, run_view


def inputs(spec):
    now = datetime(2026, 1, 1)
    row = dict(
        id=spec.run_id,
        client_id="cyber-agent",
        status="queued",
        error_code=None,
        error_detail=None,
        spec_json=spec.model_dump_json(),
        spec_sha256=canonical_sha256(spec),
        llm_route_json=None,
        created_at=now,
        updated_at=now,
        finished_at=None,
    )
    observation = dict.fromkeys(
        [
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_write_tokens",
            "model",
            "resumed_attempt",
            "event_count",
        ]
    )
    return row, observation


@pytest.mark.parametrize(
    "event_model,route_model,expected",
    [
        ("observed", "frozen", "observed"),
        (None, "frozen", "frozen"),
        (None, None, None),
    ],
)
def test_model_precedence_and_empty_usage(
    run_spec, event_model, route_model, expected
):
    row, observation = inputs(run_spec)
    observation["model"] = event_model
    row["llm_route_json"] = (
        json.dumps({"model_id": route_model}) if route_model else None
    )
    before = deepcopy(row), deepcopy(observation)
    value = run_view(row, [], observation)
    assert value.model == expected
    assert value.attempts == []
    assert value.budget is None
    assert not value.resumed_from_session
    assert value.usage.input_tokens == 0
    assert value.usage.cache_hit_rate is None
    assert (row, observation) == before


def test_resume_usage_and_budget_projection(run_spec):
    row, observation = inputs(run_spec)
    budget = BudgetUsage(
        turns_completed=3, elapsed_seconds=12, yield_reason="max_turns"
    )
    row["status"] = "yielded"
    observation.update(
        input_tokens=20,
        cache_read_tokens=80,
        output_tokens=10,
        resumed_attempt=1,
        event_count=9,
    )
    attempt = dict(
        attempt=1,
        status="yielded",
        session_id="session-1",
        worker_replica="test",
        environment_id=None,
        lease_expires_at=None,
        started_at=None,
        finished_at=None,
        error_code=None,
        error_detail=None,
        budget_json=budget.model_dump_json(),
    )
    before = deepcopy(attempt)
    value = run_view(row, [attempt], observation)
    assert value.resume_session_id == "session-1"
    assert value.resumed_from_session
    assert value.budget == value.attempts[0].budget == budget
    assert value.usage.cache_hit_rate == 0.8
    assert value.event_count == 9
    assert attempt == before


@pytest.mark.parametrize("count", [None, 0, 12])
def test_event_usage_distinguishes_missing_from_zero(count):
    row = dict(
        input_tokens=count,
        output_tokens=None,
        cache_read_tokens=None,
        cache_write_tokens=None,
        is_error=1,
        content="tool output",
        turn_index=3,
    )
    before = dict(row)
    value = event_view(row)
    assert value["is_error"] is True
    assert value["turn_index"] == 3
    assert "input_tokens" not in value
    if count is None:
        assert value["usage"] is None
    else:
        assert value["usage"]["input_tokens"] == count
    assert row == before
