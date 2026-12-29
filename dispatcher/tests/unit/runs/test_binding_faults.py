import pytest
from dispatcher_contracts.model_faults import ModelFault
from dispatcher_contracts.registry import LlmConfigChange
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from agent_dispatcher.api import create_app
from agent_dispatcher.llm.binding_faults import (
    blocked_bindings,
    clear_binding_fault,
    record_quota_fault,
)
from agent_dispatcher.llm.capacity import capacity
from agent_dispatcher.llm.registry import RegistryError
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import agent_runs, llm_binding_faults, llm_keys
from agent_dispatcher.runs.service import RunService
from tests.fixtures.llm_pool import (
    claim,
    enqueue,
    occupancy,
    release_reserved,
    service_for,
)
from tests.fixtures.llm_pool import pool_db as pool_db

FAULT = ModelFault(
    kind="quota_exhausted",
    source="healthcheck",
    http_status=402,
    message="Grok Build usage balance exhausted",
    retry_after="120",
)


def fail_quota(service, run):
    return service.fail_attempt(
        run, error_code="model_quota_exhausted", detail=FAULT.model_dump_json()
    )


def test_binding_exclusion_other_model_still_works_and_slot_retained(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    spec = enqueue(service, run_spec, "quota")
    first = claim(service)
    assert first.llm_key_id == "key-a"
    before = service.pool.registry.view().version
    assert fail_quota(service, first).status == "retry_wait"
    assert occupancy(pool_db)["key-a"] == 1  # Never release on status alone.
    assert service.pool.candidates(first.llm_route) == ["key-b"]
    assert service.pool.registry.view().version == before
    cap = capacity(service.pool, "cyber-agent")
    assert next(m for m in cap.models if m.llm_model_id == "model-a").key_capacity == 3
    assert next(m for m in cap.models if m.llm_model_id == "model-b").key_capacity == 2
    assert release_reserved(service, first)
    with pool_db.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == spec.run_id)
            .values(next_attempt_at=utcnow())
        )
    second = claim(service)
    assert second.llm_key_id == "key-b"
    failed = fail_quota(service, second)
    assert failed.status == "failed" and failed.error_code == "model_quota_exhausted"
    assert release_reserved(service, second)
    assert service.pool.candidates(first.llm_route) == []
    assert occupancy(pool_db) == {"key-a": 0, "key-b": 0}
    # No attempts/empty retries for a new Run frozen on the exhausted model.
    pending = enqueue(service, run_spec, "already-exhausted")
    assert claim(service) is None
    terminal = service.get(pending.run_id)
    assert terminal.status == "failed" and terminal.attempts == []
    assert terminal.error_code == "model_quota_exhausted"
    enqueue(service, run_spec, "other-model", model="model-b")
    assert claim(service).llm_key_id == "key-a"


def test_quota_attempt_does_not_spend_normal_retry_allowance(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    spec = enqueue(service, run_spec, "quota-then-worker-failure")
    first = claim(service)
    fail_quota(service, first)
    release_reserved(service, first)
    with pool_db.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == spec.run_id)
            .values(next_attempt_at=utcnow())
        )
    second = claim(service)
    assert second.attempt == 2
    # Attempt ordinal is 2, but this is only the first ordinary failure.
    result = service.fail_attempt(
        second, error_code="worker_process_failed", detail="temporary worker failure"
    )
    assert result.status == "retry_wait"
    release_reserved(service, second)
    with pool_db.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == spec.run_id)
            .values(next_attempt_at=utcnow())
        )
    third = claim(service)
    assert third.attempt == 3
    assert (
        service.fail_attempt(
            third, error_code="worker_process_failed", detail="failed again"
        ).status
        == "failed"
    )
    release_reserved(service, third)


def test_state_visible_without_registry_reload_and_explicit_clear(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    other = RunService(pool_db, service.config)
    enqueue(service, run_spec, "quota")
    run = claim(service)
    fail_quota(service, run)
    assert other.pool.candidates(run.llm_route) == ["key-b"]
    with pool_db.connection() as conn:
        row = conn.execute(select(llm_binding_faults)).mappings().one()
    with pytest.raises(RegistryError, match="version_conflict"):
        clear_binding_fault(pool_db, "key-a", "model-a", row["state_revision"] + 1)
    clear_binding_fault(pool_db, "key-a", "model-a", row["state_revision"])
    assert set(other.pool.candidates(run.llm_route)) == {"key-a", "key-b"}
    with pool_db.transaction() as conn:
        assert not record_quota_fault(conn, run, FAULT), (
            "Old attempt must not re-block after clear"
        )
    # User disablement cannot be undone by clearing an operational fault.
    assert other.pool.registry.view().keys[0].enabled


def test_deleted_model_does_not_leave_an_active_fault_tombstone(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "quota", model="model-b")
    run = claim(service)
    fail_quota(service, run)
    release_reserved(service, run)
    registry = service.pool.registry
    model = next(m for m in registry.view().models if m.model_id == "model-b")
    values = model.model_dump(exclude={"model_revision"}) | {"enabled": False}
    registry.apply(
        LlmConfigChange(expected_version=registry.view().version, models=[values])
    )
    registry.apply(
        LlmConfigChange(
            expected_version=registry.view().version, delete_models=["model-b"]
        )
    )
    with pool_db.connection() as conn:
        assert not conn.execute(select(llm_binding_faults)).first()
    assert service.get(run.run_id).error_code == "model_quota_exhausted"
    assert len(registry.view().keys) == 2


def test_stale_clear_cannot_affect_rotated_credentials(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "quota")
    run = claim(service)
    fail_quota(service, run)
    with pool_db.transaction() as conn:
        conn.execute(
            update(llm_keys)
            .where(llm_keys.c.key_id == run.llm_key_id)
            .values(credential_version=2)
        )
    with pytest.raises(RegistryError, match="version_conflict"):
        clear_binding_fault(pool_db, run.llm_key_id, run.spec.llm_model_id, 1)


def test_late_old_credential_fault_ignored(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "quota")
    run = claim(service)
    # Simulate delayed observation following a configuration rotation. Normal
    # registry rotation still requires disable/drain; this only tests the fence.
    with pool_db.transaction() as conn:
        conn.execute(
            update(llm_keys)
            .where(llm_keys.c.key_id == run.llm_key_id)
            .values(credential_version=2)
        )
        assert not record_quota_fault(conn, run, FAULT)
        assert blocked_bindings(conn) == {}


def test_record_idempotent_and_reserve_rechecks_state(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "quota")
    run = claim(service)
    with pool_db.transaction() as conn:
        assert record_quota_fault(conn, run, FAULT)
        assert not record_quota_fault(conn, run, FAULT)
    assert service.pool.candidates(run.llm_route) == ["key-b"]
    with pool_db.transaction() as conn:
        assert not service.pool.reserve(
            conn, run.run_id, 2, run.llm_route, "key-a", "test", utcnow()
        )
    assert occupancy(pool_db)["key-a"] == 1


def test_fault_admin_api_requires_admin_and_audits_clear(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "quota")
    run = claim(service)
    fail_quota(service, run)
    with TestClient(create_app(config, database=pool_db)) as client:
        path = "/v1/admin/llm/binding-faults"
        assert client.get(path).status_code == 401
        assert (
            client.post(
                path + "/clear",
                json={"key_id": "key-a", "model_id": "model-a", "expected_revision": 1},
            ).status_code
            == 401
        )
        headers = {"Authorization": "Bearer dummy-admin-token-only"}
        response = client.get(path, headers=headers)
        assert response.status_code == 200
        fault = response.json()["bindings"][0]
        assert fault["fault"]["retry_after"] == "120"
        response = client.post(
            path + "/clear",
            headers=headers,
            json={
                "key_id": "key-a",
                "model_id": "model-a",
                "expected_revision": fault["state_revision"],
            },
        )
        assert response.status_code == 200
        assert response.json()["bindings"][0]["state"] == "available"
        assert response.json()["bindings"][0]["cleared_at"]


def rebind_upstream(service, key_id, upstream_model):
    # An upstream change needs the binding disabled first.
    for upstream, enabled in (("model-a", False), (upstream_model, True)):
        service.pool.registry.apply(
            LlmConfigChange.model_validate(
                {
                    "expected_version": service.pool.registry.view().version,
                    "bindings": [
                        {
                            "key_id": key_id,
                            "model_id": "model-a",
                            "upstream_model": upstream,
                            "enabled": enabled,
                        }
                    ],
                }
            )
        )


def test_quota_on_pinned_upstream_fails_instead_of_waiting_on_other_upstream(
    pool_db, config, run_spec
):
    # key-b serves model-a under another upstream model; a resumed session
    # can never be reserved there, so it is not an alternative for retry.
    service = service_for(pool_db, config)
    rebind_upstream(service, "key-b", "model-a-alt")
    enqueue(service, run_spec, "pinned")
    first = claim(service)
    assert first.llm_key_id == "key-a"
    failed = fail_quota(service, first)
    assert failed.status == "failed" and failed.error_code == "model_quota_exhausted"
    assert release_reserved(service, first)
    # A fresh session on the same model still reaches the other upstream.
    enqueue(service, run_spec, "fresh")
    assert claim(service).llm_key_id == "key-b"


def test_queued_session_fails_when_its_upstream_is_exhausted_elsewhere(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    rebind_upstream(service, "key-b", "model-a-alt")
    pinned = enqueue(service, run_spec, "pinned")
    first = claim(service)
    assert first.llm_key_id == "key-a"
    retry = service.fail_attempt(
        first, error_code="worker_process_failed", detail="temporary worker failure"
    )
    assert retry.status == "retry_wait"
    assert release_reserved(service, first)
    # key-a's quota runs out (e.g. on another Run) while this Run waits to retry.
    with pool_db.transaction() as conn:
        assert record_quota_fault(conn, first, FAULT)
    assert service.pool.candidates(first.llm_route) == ["key-b"]
    with pool_db.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == pinned.run_id)
            .values(next_attempt_at=utcnow())
        )
    claimed = claim(service)
    assert claimed is None or claimed.run_id != pinned.run_id
    terminal = service.get(pinned.run_id)
    assert terminal.status == "failed"
    assert terminal.error_code == "model_quota_exhausted"
