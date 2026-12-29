"""Human waits are bounded, attempt-scoped and count overlapping time once."""

import pytest

from agent_dispatcher.runs.human_waits import HumanLoginWaits, covered_seconds


def state(now, **changes):
    return {
        "request_id": "lreq-012345abcdef",
        "run_id": "run-a",
        "attempt": 1,
        "expires_at": now + 1800,
        "status": "pending",
        "pending": True,
        **changes,
    }


def test_bounded_wait_is_owned_and_resumes_without_resetting_deadline():
    now = [1000.0]
    waits = HumanLoginWaits(clock=lambda: now[0])
    pending = state(now[0])
    waits.observe("run-a", 1, pending)
    assert waits.active("run-a", 1) == [pending["request_id"]]
    assert waits.active("other-run", 1) == []
    assert waits.active("run-a", 2) == []
    now[0] += 600
    waits.observe("run-a", 1, pending)
    assert covered_seconds(waits.intervals("run-a", 1)) == 600
    done = {**pending, "status": "handed_back", "pending": False}
    waits.observe("run-a", 1, done)
    now[0] += 30
    waits.observe("run-a", 1, done)
    assert not waits.active("run-a", 1)
    assert covered_seconds(waits.intervals("run-a", 1)) == 600
    now[0] += 7200  # Long active Runs must retain already completed pause time.
    assert covered_seconds(waits.intervals("run-a", 1)) == 600
    with pytest.raises(ValueError, match="cannot restart"):
        waits.observe("run-a", 1, pending)


@pytest.mark.parametrize(
    "changes",
    [
        {"run_id": "another"},
        {"attempt": 2},
        {"attempt": True},
        {"request_id": "../elsewhere"},
        {"expires_at": float("inf")},
        {"expires_at": True},
        {"expires_at": 1000 + 3600},
        {"pending": False},
        {"status": "verified"},
    ],
)
def test_untrusted_or_cross_owner_wait_cannot_grant_budget_time(changes):
    waits = HumanLoginWaits(clock=lambda: 1000)
    with pytest.raises(ValueError):
        waits.observe("run-a", 1, state(1000, **changes))
    assert waits.intervals("run-a", 1) == []


def test_deadline_does_not_extend_when_worker_never_polls_again():
    now = [1000.0]
    waits = HumanLoginWaits(clock=lambda: now[0])
    waits.observe("run-a", 1, state(1000))
    now[0] = 5000
    assert waits.active("run-a", 1) == []
    assert covered_seconds(waits.intervals("run-a", 1)) == 1800
    now[0] = 7000
    assert covered_seconds(waits.intervals("run-a", 1)) == 1800
    now[0] = 100_000
    assert waits.intervals("run-a", 1) == []


def test_approval_and_login_intervals_are_merged_not_added():
    assert covered_seconds([(0, 10), (5, 15), (14, 20), (30, 35)]) == 25
    assert covered_seconds([(10, 10), (20, 5)]) == 0
