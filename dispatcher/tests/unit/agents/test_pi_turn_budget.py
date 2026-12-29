"""Verify native turn/abort semantics against the worker's fixed Pi, no remote model."""

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from test_pi_result_stop import responses_server, run_pi

PROBE = Path(__file__).resolve().parents[2] / "fixtures/pi-budget-probe.ts"


@pytest.fixture
def pinned_pi():
    path = os.environ.get("PI_TEST_CLI")
    if not path:
        pytest.skip("PI_TEST_CLI must point to pinned Pi 1.4.0")
    assert subprocess.check_output([path, "--version"], text=True).strip() == "1.4.0"
    return path


def records(tmp_path):
    session = next((tmp_path / "pi-agent/sessions").rglob("*.jsonl"))
    data = [json.loads(line) for line in session.read_text().splitlines()]
    return session, [e["data"] for e in data if e.get("customType") == "budget-probe"]


def test_multiple_tools_are_one_turn(pinned_pi, tmp_path):
    with responses_server(first_tool="probe", sibling=True, repeat_tools=True) as (
        url,
        calls,
    ):
        run_pi(
            pinned_pi,
            tmp_path,
            url,
            extensions=[PROBE],
            extra_env={"TEST_MAX_TURNS": "2"},
        )
    assert len(calls) == 2
    _, counts = records(tmp_path)
    assert [r["tools"] for r in counts if "tools" in r] == [2, 2]
    assert counts[-1] == {"reason": "max_turns", "completed": 2}


def test_failed_provider_retry_is_not_an_effective_turn(pinned_pi, tmp_path):
    with responses_server(first_tool="probe", fail_first=True) as (url, calls):
        run_pi(
            pinned_pi,
            tmp_path,
            url,
            extensions=[PROBE],
            extra_env={"TEST_MAX_TURNS": "1"},
        )
    assert len(calls) == 2
    _, counts = records(tmp_path)
    assert counts[-1] == {"reason": "max_turns", "completed": 1}


def test_wall_clock_aborts_long_real_bash_and_session_can_resume(pinned_pi, tmp_path):
    start = time.monotonic()
    with responses_server(first_tool="bash") as (url, calls):
        events = run_pi(
            pinned_pi,
            tmp_path,
            url,
            extensions=[PROBE],
            extra_env={"TEST_BUDGET_MS": "1000"},
        )
        elapsed = time.monotonic() - start
        session, counts = records(tmp_path)
        assert any(r.get("reason") == "time_budget" for r in counts)
        assert elapsed < 12, "sleep 30 must be cancelled rather than finish naturally"
        assert any(e["type"] == "tool_execution_end" and e["isError"] for e in events)
        assert len(calls) == 1
        run_pi(pinned_pi, tmp_path, url, session=session)
        assert len(calls) == 2
        assert any(e.get("type") == "function_call_output" for e in calls[-1]["input"])


def test_missing_limits_do_not_install_a_turn_cap(pinned_pi, tmp_path):
    with responses_server(first_tool="probe") as (url, calls):
        run_pi(pinned_pi, tmp_path, url, extensions=[PROBE])
    _, counts = records(tmp_path)
    assert len(calls) == 2  # One tool response and one text-only response.
    assert counts[-1]["completed"] == 2
    assert not any("reason" in r for r in counts)
