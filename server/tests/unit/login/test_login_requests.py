"""Process-local human login requests behind project-browser takeover."""

import pytest

from cyber_agent.core import login_requests
from cyber_agent.core.errors import ResourceMissing, StateConflict


@pytest.fixture(autouse=True)
def reset_requests():
    login_requests._requests.clear()
    yield
    login_requests._requests.clear()


def test_unknown_request_404():
    with pytest.raises(ResourceMissing, match="不存在"):
        login_requests.status("lreq-missing")


def test_create_is_scoped_idempotent_and_status_has_no_secrets(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(login_requests.time, "time", lambda: clock[0])
    first = login_requests.create("acme", "need login", run_id="run-a", attempt=2)
    again = login_requests.create("acme", "different reason", run_id="run-a", attempt=2)
    assert again["request_id"] == first["request_id"] and again["created"] is False
    assert (
        login_requests.create("acme", "need", run_id="run-b", attempt=2)["request_id"]
        != first["request_id"]
    )
    assert (
        login_requests.create("acme", "need", run_id="run-a", attempt=3)["request_id"]
        != first["request_id"]
    )
    for kwargs in [{"run_id": "run-b"}, {"attempt": 3}]:
        with pytest.raises(StateConflict, match="Run|attempt"):
            login_requests.status(first["request_id"], **kwargs)
    clock[0] += login_requests.HUMAN_WAIT_SECONDS
    login_requests.reap_expired()
    assert login_requests.status(first["request_id"])["status"] == "expired"
    assert (
        login_requests.create("acme", "need", run_id="run-a", attempt=2)["status"]
        == "expired"
    )
    clock[0] += login_requests.RETENTION_SECONDS + 1
    login_requests.reap_expired()
    assert login_requests._requests == {}


def test_bounded_registry_rejects_more_requests(monkeypatch):
    monkeypatch.setattr(login_requests._store, "limit", 1)
    login_requests.create("acme", "need")
    with pytest.raises(StateConflict, match="队列已满"):
        login_requests.create("other", "need")


@pytest.mark.parametrize("state", ["pending", "handed_back", "expired"])
def test_owned_cancel_preserves_final_states_and_other_requests(state):
    events = []
    request = login_requests.create(
        "acme", "need", run_id="run", attempt=2, on_finish=events.append
    )
    request_id = request["request_id"]
    other = login_requests.create("acme", "other", run_id="other", attempt=2)
    if state != "pending":
        login_requests.finish(request_id, state)
    for owner in [{"run_id": "other", "attempt": 2}, {"run_id": "run", "attempt": 3}]:
        with pytest.raises(StateConflict) as exc:
            login_requests.cancel(request_id, **owner)
        assert "Run 或 attempt" in str(exc.value)
    assert login_requests.status(request_id)["status"] == state
    result = login_requests.cancel(request_id, run_id="run", attempt=2)
    expected = "cancelled" if state == "pending" else state
    assert result["status"] == expected and result["pending"] is False
    assert login_requests.cancel(request_id, run_id="run", attempt=2) == result
    assert events == [expected]
    assert login_requests.status(other["request_id"])["status"] == "pending"
    with pytest.raises(ResourceMissing, match="不存在"):
        login_requests.cancel("lreq-000000000000", run_id="run", attempt=2)


@pytest.mark.parametrize("reason", ["operator_no_account", "operator_cancelled", "browser_unavailable"])
def test_cancellation_reasons_are_monotonic_and_never_claim_handoff(reason):
    request = login_requests.create("acme", "need", run_id="run", attempt=2)
    request_id = request["request_id"]
    result = login_requests.cancel(request_id, run_id="run", attempt=2, reason=reason)
    assert result["reason"] == reason and result["handed_back"] is False
    assert login_requests.finish(request_id, "handed_back") == result
    assert login_requests.cancel(request_id, run_id="run", attempt=2, reason="operator_no_account") == result
    assert ("没有可用账号" in result["note"]) is (reason == "operator_no_account")


def test_cancel_does_not_publish_unrecognized_reason():
    request = login_requests.create("acme", "need", run_id="run")
    result = login_requests.cancel(request["request_id"], run_id="run", attempt=1, reason="untrusted")
    assert "reason" not in result


def test_cleanup_identity_is_retained_until_compensation_finishes(monkeypatch):
    clock, pending = [1000.0], [True]
    monkeypatch.setattr(login_requests.time, "time", lambda: clock[0])
    request = login_requests.create("scope", "need", run_id="run", retain=lambda: pending[0])
    login_requests.cancel(request["request_id"], run_id="run", attempt=1)
    clock[0] += login_requests.RETENTION_SECONDS + 1
    login_requests.reap_expired()
    assert login_requests.status(request["request_id"])["status"] == "cancelled"
    pending[0] = False
    login_requests.reap_expired()
    with pytest.raises(ResourceMissing):
        login_requests.status(request["request_id"])
