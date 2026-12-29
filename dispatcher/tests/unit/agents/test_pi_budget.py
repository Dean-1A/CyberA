import json

import pytest
from test_pi_result_stop import responses_server, run_pi
from test_pi_turn_budget import pinned_pi as pinned_pi_fixture

pinned_pi = pinned_pi_fixture


def budget_env(tmp_path, *, seconds=None, turns=None, settlement=False):
    return {
        "AGENT_DISPATCHER_AGENT_BUDGET": json.dumps(
            {"max_seconds": seconds, "max_turns": turns}
        ),
        "AGENT_DISPATCHER_BUDGET_PATH": str(tmp_path / "budget.json"),
        "AGENT_DISPATCHER_EXECUTION_NONCE": "test-nonce",
        "AGENT_DISPATCHER_ATTEMPT": "1",
        "AGENT_DISPATCHER_SETTLEMENT": "1" if settlement else "0",
    }


@pytest.mark.parametrize(
    "seconds,turns,reason",
    [
        (None, 2, "max_turns"),
        (10, 2, "max_turns"),
        (1, None, "time_budget"),
        (1, 100, "time_budget"),
    ],
)
def test_native_budget_yields(pinned_pi, tmp_path, seconds, turns, reason):
    with responses_server(
        first_tool="bash" if reason == "time_budget" else "probe", repeat_tools=True
    ) as (url, calls):
        events = run_pi(
            pinned_pi,
            tmp_path,
            url,
            extra_env=budget_env(tmp_path, seconds=seconds, turns=turns),
        )
    record = json.loads((tmp_path / "budget.json").read_text())
    assert record["nonce"] == "test-nonce"
    assert record["run_id"] == "run-1" and record["attempt"] == 1
    assert record["usage"]["yield_reason"] == reason
    assert len(calls) == (2 if reason == "max_turns" else 1)
    assert any(
        e["type"] == "dispatcher_budget" and e["state"] == "yielded" for e in events
    )
    assert not any(e["type"] == "auto_retry_start" for e in events)
    assert "剩余预算" not in json.dumps(calls, ensure_ascii=False)


def test_accepted_result_wins_over_turn_cap(pinned_pi, tmp_path):
    with responses_server(sibling=True) as (url, calls):
        run_pi(
            pinned_pi,
            tmp_path,
            url,
            extra_env=budget_env(tmp_path, seconds=10, turns=1),
        )
    usage = json.loads((tmp_path / "budget.json").read_text())["usage"]
    assert usage["turns_completed"] == 1
    assert usage["yield_reason"] is None
    assert len(calls) == 1


def test_disabled_dimensions_stay_unlimited_and_retry_does_not_count(
    pinned_pi, tmp_path
):
    with responses_server(first_tool="probe", fail_first=True) as (url, calls):
        run_pi(pinned_pi, tmp_path, url, extra_env=budget_env(tmp_path))
    usage = json.loads((tmp_path / "budget.json").read_text())["usage"]
    assert usage["limits"] == {"max_seconds": None, "max_turns": None}
    assert usage["turns_completed"] == 2
    assert usage["yield_reason"] is None
    assert len(calls) == 3
    assert "剩余预算" not in json.dumps(calls, ensure_ascii=False)
