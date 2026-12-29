import os

import pytest
from dispatcher_contracts.registry import LlmConfigChange
from pydantic import ValidationError
from sqlalchemy import select, update

from agent_dispatcher.llm.registry import ModelRegistry, RegistryError
from agent_dispatcher.persistence.tables import llm_key_leases
from tests.fixtures.llm_pool import (
    claim,
    enqueue,
    initial_change,
    release_reserved,
    service_for,
)
from tests.fixtures.llm_pool import pool_db as pool_db

IDENTITY = {"key_id": "key-a", "model_id": "model-a"}


def disable(registry, identity=IDENTITY):
    binding = next(
        b
        for b in registry.view().bindings
        if b.key_id == identity["key_id"] and b.model_id == identity["model_id"]
    )
    registry.apply(
        LlmConfigChange(
            expected_version=registry.view().version,
            bindings=[
                binding.model_dump(exclude={"binding_revision"}) | {"enabled": False}
            ],
        )
    )


def deletion(registry, identities=None):
    return LlmConfigChange(
        expected_version=registry.view().version,
        delete_bindings=identities or [IDENTITY],
    )


def test_delete_disabled_binding_preserves_key_model_and_other_bindings(
    pool_db, config
):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    disable(registry)
    before = registry.view()
    change = deletion(registry)
    preview = registry.preview(change)
    assert preview.applicable
    assert len(preview.changes) == 1
    assert preview.changes[0].changed_fields == ["deleted"]
    assert preview.changes[0].requires_drain
    assert registry.view() == before
    assert registry.apply(change).version == before.version + 1
    after = registry.view()
    assert after.keys == before.keys
    assert after.models == before.models
    assert after.bindings == [
        b for b in before.bindings if (b.key_id, b.model_id) != ("key-a", "model-a")
    ]
    assert ModelRegistry(pool_db, config).view() == after
    with pytest.raises(RegistryError, match="config_version_conflict"):
        registry.apply(change)


def test_delete_enabled_and_missing_binding_is_atomic(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    before = registry.view()
    assert registry.preview(deletion(registry)).blockers == ["binding_must_be_disabled"]
    with pytest.raises(RegistryError, match="binding_must_be_disabled"):
        registry.apply(deletion(registry))
    assert registry.view() == before
    disable(registry)
    before = registry.view()
    with pytest.raises(RegistryError, match="binding_not_found"):
        registry.apply(
            deletion(registry, [IDENTITY, {"key_id": "missing", "model_id": "model-a"}])
        )
    assert registry.view() == before


@pytest.mark.parametrize("state", ["reserved", "running", "releasing", "uncertain"])
def test_binding_deletion_waits_for_all_unreleased_lease_states(
    pool_db, config, run_spec, state
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "binding-delete")
    current = claim(service)
    assert current.llm_key_id == "key-a"
    registry = service.pool.registry
    disable(registry)
    with pool_db.transaction() as conn:
        conn.execute(update(llm_key_leases).values(state=state))
    assert registry.preview(deletion(registry)).blockers == ["binding_must_be_drained"]
    with pytest.raises(RegistryError, match="binding_must_be_drained"):
        registry.apply(deletion(registry))
    assert release_reserved(service, current)
    registry.apply(deletion(registry))
    with pool_db.connection() as conn:
        lease = conn.execute(select(llm_key_leases)).mappings().one()
        assert (lease["key_id"], lease["model_id"], lease["state"]) == (
            "key-a",
            "model-a",
            "released",
        )


def test_other_binding_occupancy_does_not_block_deletion(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "other-binding", model="model-b")
    current = claim(service)
    assert current.llm_key_id == "key-a"
    registry = service.pool.registry
    disable(registry)
    assert registry.preview(deletion(registry)).applicable
    registry.apply(deletion(registry))
    assert next(k for k in registry.view().keys if k.key_id == "key-a").in_use == 1
    assert release_reserved(service, current)


def test_recreated_binding_cannot_reauthorize_frozen_route_or_stale_pool(
    pool_db, config, run_spec
):
    from datetime import timedelta

    from agent_dispatcher.persistence import utcnow
    from agent_dispatcher.runs.service import RunService

    service = service_for(pool_db, config)
    enqueue(service, run_spec, "frozen")
    current = claim(service)
    assert release_reserved(service, current)
    stale = RunService(pool_db, config)
    registry = service.pool.registry
    disable(registry)
    registry.apply(deletion(registry))
    binding = initial_change().bindings[0]
    registry.apply(
        LlmConfigChange(expected_version=registry.view().version, bindings=[binding])
    )
    assert service.pool.candidates(current.llm_route) == ["key-b"]
    assert "key-a" in stale.pool.candidates(current.llm_route)
    with pool_db.transaction() as conn:
        assert not stale.pool.reserve(
            conn,
            "stale-reservation",
            1,
            current.llm_route,
            "key-a",
            None,
            utcnow() + timedelta(minutes=1),
        )


def test_deleted_binding_cleans_fault_but_preserves_run_history(
    pool_db, config, run_spec
):
    from dispatcher_contracts.model_faults import ModelFault

    from agent_dispatcher.persistence.tables import llm_binding_faults

    service = service_for(pool_db, config)
    enqueue(service, run_spec, "quota")
    current = claim(service)
    service.fail_attempt(
        current,
        error_code="model_quota_exhausted",
        detail=ModelFault(
            kind="quota_exhausted", source="healthcheck", message="quota exhausted"
        ).model_dump_json(),
    )
    assert release_reserved(service, current)
    registry = service.pool.registry
    disable(registry)
    registry.apply(deletion(registry))
    with pool_db.connection() as conn:
        assert not conn.execute(select(llm_binding_faults)).first()
    assert service.get(current.run_id).error_code == "model_quota_exhausted"


@pytest.mark.parametrize(
    "extra",
    [
        {"delete_bindings": [IDENTITY, IDENTITY]},
        {"bindings": [initial_change().bindings[0]]},
        {"delete_models": ["model-a"]},
    ],
)
def test_conflicting_binding_changes_are_rejected(extra):
    with pytest.raises(ValidationError):
        LlmConfigChange.model_validate(
            {"expected_version": 0, "delete_bindings": [IDENTITY], **extra}
        )


@pytest.mark.skipif(
    not os.environ.get("LLM_POOL_TEST_MYSQL"), reason="requires MySQL row locks"
)
def test_concurrent_dispatchers_cannot_delete_with_the_same_config_version(
    pool_db, config
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    disable(registry)
    second = {"key_id": "key-b", "model_id": "model-a"}
    disable(registry, second)
    before = registry.view()
    registries = [ModelRegistry(pool_db, config), ModelRegistry(pool_db, config)]
    barrier = Barrier(2)

    def apply(pair):
        writer, identity = pair
        barrier.wait(timeout=10)
        try:
            writer.apply(
                LlmConfigChange(
                    expected_version=before.version, delete_bindings=[identity]
                )
            )
            return "applied"
        except RegistryError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(apply, zip(registries, [IDENTITY, second]))) == [
            "applied",
            "config_version_conflict",
        ]
    assert registry.view().version == before.version + 1
    assert len(registry.view().bindings) == len(before.bindings) - 1
