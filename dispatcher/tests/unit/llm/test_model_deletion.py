import pytest
from dispatcher_contracts.registry import LlmConfigChange
from pydantic import ValidationError

from agent_dispatcher.llm.registry import ModelRegistry, RegistryError
from tests.fixtures.llm_pool import (
    claim,
    enqueue,
    initial_change,
    release_reserved,
    service_for,
)
from tests.fixtures.llm_pool import pool_db as pool_db


def disable(registry, model_id="model-a"):
    model = next(m for m in initial_change().models if m.model_id == model_id)
    registry.apply(
        LlmConfigChange(
            expected_version=registry.view().version,
            models=[model.model_copy(update={"enabled": False})],
        )
    )


def test_delete_disabled_model_cascades_bindings_not_keys(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    disable(registry)
    before = registry.view()
    change = LlmConfigChange(expected_version=before.version, delete_models=["model-a"])
    preview = registry.preview(change)
    assert preview.applicable
    assert len(preview.changes) == 3
    assert all(d.changed_fields == ["deleted"] for d in preview.changes)
    assert registry.view() == before
    assert registry.apply(change).version == before.version + 1
    after = registry.view()
    assert after.keys == before.keys
    assert {m.model_id for m in after.models} == {"model-b", "model-c"}
    assert all(b.model_id != "model-a" for b in after.bindings)
    assert ModelRegistry(pool_db, config).view() == after
    with pytest.raises(RegistryError, match="config_version_conflict"):
        registry.apply(change)


def test_delete_enabled_or_missing_model_is_atomic(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    before = registry.view()
    change = LlmConfigChange(expected_version=before.version, delete_models=["model-a"])
    assert registry.preview(change).blockers == ["model_must_be_disabled"]
    with pytest.raises(RegistryError, match="model_must_be_disabled"):
        registry.apply(change)
    disable(registry)
    before = registry.view()
    with pytest.raises(RegistryError, match="model_not_found"):
        registry.apply(
            LlmConfigChange(
                expected_version=before.version,
                delete_models=["model-a", "missing"],
            )
        )
    assert registry.view() == before


def test_delete_waits_for_lease_release_and_preserves_history(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "delete")
    current = claim(service)
    assert current
    registry = service.pool.registry
    disable(registry)
    change = LlmConfigChange(
        expected_version=registry.view().version, delete_models=["model-a"]
    )
    assert registry.preview(change).blockers == ["model_must_be_drained"]
    with pytest.raises(RegistryError, match="model_must_be_drained"):
        registry.apply(change)
    assert release_reserved(service, current)
    registry.apply(change)
    from sqlalchemy import select

    from agent_dispatcher.persistence.tables import llm_key_leases

    with pool_db.connection() as conn:
        lease = conn.execute(select(llm_key_leases)).mappings().one()
        assert lease["model_id"] == "model-a"
        assert lease["state"] == "released"


@pytest.mark.parametrize(
    "extra",
    [
        {"delete_models": ["model-a", "model-a"]},
        {"models": [initial_change().models[0]]},
        {"bindings": [initial_change().bindings[0]]},
    ],
)
def test_reject_conflicting_deletion_payload(extra):
    with pytest.raises(ValidationError):
        LlmConfigChange.model_validate(
            {
                "expected_version": 0,
                "delete_models": ["model-a"],
                **extra,
            }
        )
