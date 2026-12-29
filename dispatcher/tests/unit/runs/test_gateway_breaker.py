from datetime import timedelta

import pytest
from dispatcher_contracts.model_faults import ModelFault
from sqlalchemy import select, update

from agent_dispatcher.llm import gateway_probe
from agent_dispatcher.llm.faults import classify_model_fault
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import agent_runs, llm_keys
from tests.fixtures.llm_pool import claim, release_reserved, service_for
from tests.fixtures.llm_pool import pool_db as pool_db

TRANSIENT = ModelFault(
    kind="transient_error", source="model_request", http_status=503, message="upstream down"
)
UNKNOWN = ModelFault(
    kind="unknown", source="model_request", http_status=400, message="request rejected"
)


def enqueue(service, run_spec, suffix, *, model="model-b", attempts=2):
    retry = run_spec.execution.retry.model_copy(update={"max_attempts": attempts})
    spec = run_spec.model_copy(
        update={
            "run_id": f"pool/{suffix}",
            "llm_model_id": model,
            "execution": run_spec.execution.model_copy(update={"retry": retry}),
        }
    )
    service.create(spec, client_id="cyber-agent")
    return spec


def fail(service, pool_db, spec, fault, code):
    """Claim the Run's next attempt, fail it, and make the Run claimable again."""
    claimed = claim(service)
    assert claimed is not None and claimed.run_id == spec.run_id
    result = service.fail_attempt(claimed, error_code=code, detail=fault.model_dump_json())
    release_reserved(service, claimed)
    with pool_db.transaction() as conn:
        conn.execute(
            update(agent_runs).where(agent_runs.c.id == spec.run_id).values(next_attempt_at=utcnow())
        )
    return result


def paused(service):
    return service.pool.breakers.paused()


def after_the_pause():
    """A clock reading past the first pause (2 minutes) without sleeping."""
    return utcnow() + timedelta(minutes=3)


def trip_key_a(service, pool_db, run_spec):
    """Two Runs on model-b (bound only to key-a) fail three times in total."""
    first = enqueue(service, run_spec, "first")
    fail(service, pool_db, first, TRANSIENT, "model_transient_error")
    fail(service, pool_db, first, TRANSIENT, "model_transient_error")
    second = enqueue(service, run_spec, "second")
    return first, second, fail(service, pool_db, second, TRANSIENT, "model_transient_error")


def test_edge_block_page_is_gateway_fault_but_json_403_is_a_credential_fault():
    html = classify_model_fault(
        {"http_status": 403, "message": "<!DOCTYPE html><html>Attention Required! | Cloudflare"},
        source="model_request",
        redact=str,
    )
    assert html.kind == "transient_error"
    json_403 = classify_model_fault(
        {"http_status": 403, "message": '{"error": "invalid api key"}'},
        source="model_request",
        redact=str,
    )
    assert json_403.kind == "access_or_auth_error"


def test_one_session_failing_alone_never_pauses_the_gateway(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    spec = enqueue(service, run_spec, "lonely", attempts=5)
    for _ in range(4):
        assert fail(service, pool_db, spec, TRANSIENT, "model_transient_error").error_code == (
            "model_transient_error"
        )
    assert paused(service) == set()
    route = service.pool.model_route("model-b")
    assert service.pool.candidates(route) == ["key-a"]


def test_requests_the_upstream_rejects_never_pause_the_gateway(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    for name in ("one", "two", "three"):
        spec = enqueue(service, run_spec, name)
        fail(service, pool_db, spec, UNKNOWN, "model_unknown")
    assert paused(service) == set()


def test_failures_across_runs_pause_the_gateway_and_waiting_is_free(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    first, second, tripped = trip_key_a(service, pool_db, run_spec)

    assert paused(service) == {"key-a"}
    # The attempt that tripped the breaker is the gateway's failure, not the Run's.
    assert tripped.error_code == "model_gateway_unavailable"
    assert tripped.status == "retry_wait"
    with pool_db.connection() as conn:
        from agent_dispatcher.runs.rows import ordinary_attempt_count

        assert ordinary_attempt_count(conn, second.run_id) == 0

    route = service.pool.model_route("model-b")
    assert service.pool.candidates(route) == []
    assert service.pool.candidates(route, include_paused=True) == ["key-a"]
    # Waiting Runs stay queued; being unable to run is not a quota failure.
    assert claim(service) is None
    with pool_db.connection() as conn:
        row = conn.execute(select(agent_runs).where(agent_runs.c.id == second.run_id)).mappings().one()
    assert row["status"] == "retry_wait"
    assert row["llm_wait_reason"] == "llm_gateway_paused"
    # A model that also has a healthy gateway keeps running on it.
    other = enqueue(service, run_spec, "elsewhere", model="model-a")
    assert claim(service).llm_key_id == "key-b" and other.run_id == "pool/elsewhere"


def test_probe_waits_for_the_pause_to_end(pool_db, config, run_spec, monkeypatch):
    service = service_for(pool_db, config)
    trip_key_a(service, pool_db, run_spec)
    monkeypatch.setattr(gateway_probe, "probe_key", lambda pool, key_id: pytest.fail("too early"))
    assert gateway_probe.run_probes(service.pool) == 0
    assert paused(service) == {"key-a"}


def test_successful_probe_restores_traffic_and_old_failures_do_not_retrip(
    pool_db, config, run_spec, monkeypatch
):
    service = service_for(pool_db, config)
    trip_key_a(service, pool_db, run_spec)
    monkeypatch.setattr(gateway_probe, "probe_key", lambda pool, key_id: None)
    assert gateway_probe.run_probes(service.pool, now=after_the_pause()) == 1

    assert paused(service) == set()
    assert service.pool.candidates(service.pool.model_route("model-b")) == ["key-a"]
    # The outage's failures are settled: one new failure is just one failure.
    third = enqueue(service, run_spec, "third")
    assert fail(service, pool_db, third, TRANSIENT, "model_transient_error").error_code == (
        "model_transient_error"
    )
    assert paused(service) == set()


def test_failed_probe_doubles_the_pause_and_keeps_traffic_off(
    pool_db, config, run_spec, monkeypatch
):
    service = service_for(pool_db, config)
    trip_key_a(service, pool_db, run_spec)
    monkeypatch.setattr(gateway_probe, "probe_key", lambda pool, key_id: TRANSIENT)
    now = after_the_pause()
    assert gateway_probe.run_probes(service.pool, now=now) == 1

    assert paused(service) == {"key-a"}
    (view,) = service.pool.breakers.views()
    assert view["trips"] == 2
    assert view["paused_until"] - now == timedelta(minutes=4)
    # Not probed again until the doubled pause ends.
    assert gateway_probe.run_probes(service.pool, now=now + timedelta(minutes=3)) == 0
    assert gateway_probe.run_probes(service.pool, now=now + timedelta(minutes=5)) == 1


def test_probe_that_cannot_run_is_retried_without_escalating(pool_db, config, run_spec, monkeypatch):
    service = service_for(pool_db, config)
    trip_key_a(service, pool_db, run_spec)
    monkeypatch.setattr(gateway_probe, "probe_key", lambda pool, key_id: gateway_probe.SKIPPED)
    now = after_the_pause()
    assert gateway_probe.run_probes(service.pool, now=now) == 1
    assert service.pool.breakers.views()[0]["trips"] == 1
    assert gateway_probe.run_probes(service.pool, now=now) == 1  # Due again on the next pass.


def test_a_probe_in_flight_is_not_started_twice(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    trip_key_a(service, pool_db, run_spec)
    now = after_the_pause()
    assert service.pool.breakers.claim_due_probes(now) == ["key-a"]
    assert service.pool.breakers.claim_due_probes(now) == []
    # A probe that never reported back is abandoned after a while.
    assert service.pool.breakers.claim_due_probes(now + timedelta(minutes=3)) == ["key-a"]


def test_administrator_can_clear_a_pause(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    trip_key_a(service, pool_db, run_spec)
    assert service.pool.breakers.clear("key-a")
    assert not service.pool.breakers.clear("key-a")
    assert paused(service) == set()
    assert service.pool.breakers.views()[0]["paused"] is False


class FakeResponse:
    def __init__(self, status_code, text=""):
        self.status_code, self.text = status_code, text


class FakeClient:
    def __init__(self, response):
        self.response, self.requests = response, []

    def post(self, url, **kwargs):
        self.requests.append((url, kwargs))
        return self.response

    def close(self):
        pass


@pytest.mark.parametrize(
    ("response", "kind"),
    [
        (FakeResponse(200, ""), None),  # A reasoning model may answer with nothing.
        (FakeResponse(404, "{}"), "unknown"),
        (FakeResponse(503, "unavailable"), "transient_error"),
        (FakeResponse(403, "<html>blocked</html>"), "transient_error"),
        (FakeResponse(401, '{"error":"bad key"}'), "access_or_auth_error"),
    ],
)
def test_probe_judges_only_whether_the_gateway_answers(
    pool_db, config, run_spec, monkeypatch, response, kind
):
    service = service_for(pool_db, config)
    client = FakeClient(response)
    monkeypatch.setattr(gateway_probe, "http_client", lambda: client)
    outcome = gateway_probe.probe_key(service.pool, "key-a")
    assert (outcome.kind if outcome else None) == kind
    ((_, request),) = client.requests
    # Never a reasoning pass: no thinking parameters and a tiny output.
    assert request["json"].get("max_output_tokens", request["json"].get("max_tokens")) == 16
    assert "reasoning" not in request["json"]
    with pool_db.connection() as conn:
        assert conn.execute(select(llm_keys.c.in_use).where(llm_keys.c.key_id == "key-a")).scalar_one() == 0


def test_restart_forgets_the_pause_but_the_next_failure_pauses_again(pool_db, config, run_spec):
    from agent_dispatcher.llm.gateway_breaker import GatewayBreakers

    service = service_for(pool_db, config)
    trip_key_a(service, pool_db, run_spec)
    service.pool.breakers = GatewayBreakers()  # What a Dispatcher restart leaves behind.
    assert paused(service) == set()
    # Failures are counted from the persisted attempts, so a gateway that is still
    # down does not get a fresh budget of failures to burn.
    third = enqueue(service, run_spec, "third")
    assert fail(service, pool_db, third, TRANSIENT, "model_transient_error").error_code == (
        "model_gateway_unavailable"
    )
    assert paused(service) == {"key-a"}
