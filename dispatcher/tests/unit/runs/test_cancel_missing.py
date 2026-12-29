"""Cancellation fences absent Runs without validating or launching execution."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import Mock

import pytest
from dispatcher_contracts import canonical_sha256
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from agent_dispatcher.api import create_app
from agent_dispatcher.llm.registry import ModelRegistry
from agent_dispatcher.persistence import agent_run_attempts, agent_runs, callback_outbox
from agent_dispatcher.persistence.tables import llm_key_leases
from agent_dispatcher.runs.rows import (
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherNotFound,
    DispatcherStateError,
)
from agent_dispatcher.runs.service import RunService
from tests.fixtures.llm_pool import SECRET_A, initial_change
from tests.fixtures.llm_pool import pool_db as pool_db


@pytest.fixture
def service(pool_db, config):
    ModelRegistry(pool_db, config).apply(initial_change())
    return RunService(pool_db, config)


def test_missing_profile_can_be_cancelled_but_not_created(service, run_spec):
    spec = run_spec.model_copy(update={"approval_profile": "dast"})
    with pytest.raises(DispatcherStateError, match="approval profile"):
        service.create(spec, client_id="cyber-agent")
    service._validate_spec = Mock(side_effect=AssertionError("must not validate execution"))
    service.pool.route = Mock(side_effect=AssertionError("must not resolve model"))
    run = service.cancel(spec.run_id, "cyber-agent", "delete", "destroy", spec=spec)
    assert run.status == "cancelled" and run.finished_at is not None
    assert run.spec_sha256 == canonical_sha256(spec)
    assert not run.attempts
    with service.database.connection() as conn:
        row = conn.execute(select(agent_runs)).mappings().one()
        assert row["attempt_count"] == 0
        assert row["llm_route_json"] is None and row["llm_session_origin"] is None
        for table in (agent_run_attempts, callback_outbox, llm_key_leases):
            assert not conn.execute(select(table)).first()
    late, created = service.create(spec, client_id="cyber-agent")
    assert not created and late.status == "cancelled"
    assert service.claim_next("worker") is None


def test_missing_without_spec_stays_not_found(service, run_spec):
    with pytest.raises(DispatcherNotFound):
        service.cancel(run_spec.run_id, "cyber-agent", "delete", "destroy")


def test_attempt_scoped_cancel_does_not_cancel_successor(service, run_spec):
    service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("worker")
    assert claim is not None and claim.attempt == 1
    with service.database.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == run_spec.run_id)
            .values(attempt_count=2)
        )
    with pytest.raises(DispatcherConflict, match="attempt is stale"):
        service.cancel(
            run_spec.run_id, "cyber-agent", "stale browser", "retain",
            expected_attempt=1,
        )
    current = service.get(run_spec.run_id)
    assert current.status != "cancelled"
    assert current.attempts[0].status != "cancelled"


def test_attempt_scoped_cancel_is_idempotent(service, run_spec):
    service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("worker")
    assert claim is not None
    for _ in range(2):
        result = service.cancel(
            run_spec.run_id, "cyber-agent", "failed browser", "retain",
            expected_attempt=claim.attempt,
        )
        assert result.status == "cancelled"
        assert result.attempts[-1].status == "cancelled"
    assert service.cancellation_action(run_spec.run_id) == "retain"


def test_attempt_scoped_cancel_cannot_reserve_an_absent_run(service, run_spec):
    with pytest.raises(DispatcherStateError, match="existing Run"):
        service.cancel(
            run_spec.run_id, "cyber-agent", "failed browser", "retain",
            spec=run_spec, expected_attempt=1,
        )
    with service.database.connection() as conn:
        assert not conn.execute(select(agent_runs)).first()


def test_api_attempt_scoped_cancel_checks_generation_and_schema(service, run_spec):
    service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("worker")
    assert claim is not None
    with TestClient(create_app(service.config, database=service.database)) as client:
        path = f"/v1/runs/{run_spec.run_id}/cancel"
        headers = {"Authorization": "Bearer client-secret"}
        payload = {"reason": "failed browser", "environment_action": "retain"}
        for invalid in (True, "1", 0):
            response = client.post(
                path, headers=headers, json={**payload, "expected_attempt": invalid}
            )
            assert response.status_code == 422, response.text
        response = client.post(
            path, headers=headers, json={**payload, "expected_attempt": claim.attempt + 1}
        )
        assert response.status_code == 409, response.text
        assert service.get(run_spec.run_id).status != "cancelled"
        response = client.post(
            path, headers=headers, json={**payload, "expected_attempt": claim.attempt}
        )
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "cancelled"


def test_invalid_identity_client_and_credentials_do_not_insert(service, run_spec):
    cases = [
        ("wrong-id", "cyber-agent", run_spec, DispatcherConflict),
        (run_spec.run_id, "unknown-client", run_spec, DispatcherAuthError),
        (run_spec.run_id, "cyber-agent", run_spec.model_copy(update={
            "prompt": run_spec.prompt.model_copy(update={"text": SECRET_A})
        }), DispatcherStateError),
    ]
    for run_id, client, spec, error in cases:
        with pytest.raises(error):
            service.cancel(run_id, client, "delete", "destroy", spec=spec)
    with service.database.connection() as conn:
        assert not conn.execute(select(agent_runs)).first()


def test_existing_spec_and_ownership_are_immutable(service, run_spec, config):
    service.create(run_spec, client_id="cyber-agent")
    changed = run_spec.model_copy(update={"approval_profile": "different"})
    with pytest.raises(DispatcherConflict):
        service.cancel(run_spec.run_id, "cyber-agent", "delete", "destroy", spec=changed)
    other_config = config.model_copy(deep=True)
    other_config.clients["other"] = config.clients["cyber-agent"].model_copy()
    other = RunService(service.database, other_config)
    with pytest.raises(DispatcherNotFound):
        other.cancel(run_spec.run_id, "other", "delete", "destroy", spec=run_spec)
    other_namespace = RunService(service.database, config.model_copy(update={"namespace": "other"}))
    with pytest.raises(DispatcherNotFound):
        other_namespace.cancel(run_spec.run_id, "cyber-agent", "delete", "destroy", spec=run_spec)
    assert service.get(run_spec.run_id).status == "queued"
    assert service.get(run_spec.run_id).spec_sha256 == canonical_sha256(run_spec)


def test_repeated_cancel_strength_is_monotonic(service, run_spec):
    for action in ("stop", "destroy", "retain", "stop"):
        service.cancel(run_spec.run_id, "cyber-agent", "cleanup", action, spec=run_spec)
    assert service.cancellation_action(run_spec.run_id) == "destroy"
    assert service.get(run_spec.run_id).status == "cancelled"
    assert service.claim_next("worker") is None


def test_create_winner_retains_attempt_for_cleanup(service, run_spec):
    service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("worker")
    assert claim is not None
    cancelled = service.cancel(run_spec.run_id, "cyber-agent", "delete", "destroy", spec=run_spec)
    assert cancelled.status == "cancelled"
    assert len(cancelled.attempts) == 1 and cancelled.attempts[0].status == "cancelled"
    assert service.cancellation_action(run_spec.run_id) == "destroy"


def test_succeeded_run_still_rejects_cancellation(service, run_spec):
    service.create(run_spec, client_id="cyber-agent")
    with service.database.transaction() as conn:
        conn.execute(update(agent_runs).values(status="succeeded"))
    with pytest.raises(DispatcherConflict, match="succeeded"):
        service.cancel(run_spec.run_id, "cyber-agent", "delete", spec=run_spec)


def test_cancel_wins_after_create_lookup_before_insert(service, run_spec, monkeypatch):
    validate = service._validate_spec
    def interleave(spec, *, client_id):
        service.cancel(spec.run_id, client_id, "delete", "destroy", spec=spec)
        validate(spec, client_id=client_id)
    monkeypatch.setattr(service, "_validate_spec", interleave)
    run, created = service.create(run_spec, client_id="cyber-agent")
    assert not created and run.status == "cancelled"
    assert service.claim_next("worker") is None


@pytest.mark.parametrize("operations", [("create", "destroy"), ("stop", "destroy")])
def test_concurrent_creation_and_cancellation(service, run_spec, operations):
    barrier = Barrier(2)
    def call(operation):
        barrier.wait(timeout=10)
        if operation == "create":
            return service.create(run_spec, client_id="cyber-agent")[0]
        return service.cancel(run_spec.run_id, "cyber-agent", "cleanup", operation, spec=run_spec)
    with ThreadPoolExecutor(max_workers=2) as executor:
        list(executor.map(call, operations))
    assert service.get(run_spec.run_id).status == "cancelled"
    assert service.cancellation_action(run_spec.run_id) == "destroy"
    assert service.claim_next("worker") is None


def test_api_absent_cancellation_preserves_schema_auth_and_frozen_hash(service, run_spec):
    spec = run_spec.model_copy(update={"approval_profile": "dast"})
    body = {"reason": "delete", "environment_action": "destroy", "spec": spec.model_dump(mode="json")}
    with TestClient(create_app(service.config, database=service.database)) as client:
        path = f"/v1/runs/{spec.run_id}/cancel"
        assert client.post(path, json=body).status_code == 401
        assert client.post(path, json=body, headers={
            "Authorization": "Bearer client-secret", "X-Dispatcher-Namespace": "other"
        }).status_code == 409
        response = client.post(path, json=body, headers={"Authorization": "Bearer client-secret"})
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "cancelled"
        assert response.json()["spec_sha256"] == canonical_sha256(spec)
        body["spec"]["runtime"]["kind"] = "invalid"
        assert client.post(path, json=body, headers={"Authorization": "Bearer client-secret"}).status_code == 422
