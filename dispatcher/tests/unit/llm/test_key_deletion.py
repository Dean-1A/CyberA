import pytest
from dispatcher_contracts.registry import LlmConfigChange
from pydantic import ValidationError
from sqlalchemy import insert, select

from agent_dispatcher.llm.registry import ModelRegistry, RegistryError
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import llm_binding_faults, llm_key_leases
from tests.fixtures.llm_pool import (
    claim,
    enqueue,
    initial_change,
    release_reserved,
    service_for,
)
from tests.fixtures.llm_pool import pool_db as pool_db


def disable(registry, key_id="key-a"):
    key = next(k for k in initial_change().keys if k.key_id == key_id)
    registry.apply(
        LlmConfigChange(
            expected_version=registry.view().version,
            keys=[key.model_copy(update={"enabled": False, "api_key": None})],
        )
    )


def test_delete_disabled_key_cascades_bindings_not_models(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    disable(registry)
    before = registry.view()
    change = LlmConfigChange(expected_version=before.version, delete_keys=["key-a"])
    preview = registry.preview(change)
    assert preview.applicable
    assert sorted((d.resource, d.key_id, d.model_id) for d in preview.changes) == [
        ("binding", "key-a", "model-a"),
        ("binding", "key-a", "model-b"),
        ("key", "key-a", None),
    ]
    assert all(d.changed_fields == ["deleted"] for d in preview.changes)
    assert registry.view() == before
    assert registry.apply(change).version == before.version + 1
    after = registry.view()
    assert after.models == before.models
    assert [k.key_id for k in after.keys] == ["key-b"]
    assert {(b.key_id, b.model_id) for b in after.bindings} == {
        ("key-b", "model-a"),
        ("key-b", "model-c"),
    }
    assert ModelRegistry(pool_db, config).view() == after
    with pytest.raises(RegistryError, match="config_version_conflict"):
        registry.apply(change)


def test_delete_enabled_or_missing_key_is_atomic(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    before = registry.view()
    change = LlmConfigChange(expected_version=before.version, delete_keys=["key-a"])
    assert registry.preview(change).blockers == ["key_must_be_disabled"]
    with pytest.raises(RegistryError, match="key_must_be_disabled"):
        registry.apply(change)
    disable(registry)
    before = registry.view()
    with pytest.raises(RegistryError, match="key_not_found"):
        registry.apply(
            LlmConfigChange(
                expected_version=before.version,
                delete_keys=["key-a", "missing"],
            )
        )
    assert registry.view() == before


def test_delete_waits_for_lease_release_and_preserves_history(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "delete-key")
    current = claim(service)
    assert current
    registry = service.pool.registry
    with pool_db.connection() as conn:
        key_id = conn.execute(select(llm_key_leases.c.key_id)).scalar_one()
    disable(registry, key_id)
    change = LlmConfigChange(
        expected_version=registry.view().version, delete_keys=[key_id]
    )
    assert registry.preview(change).blockers == ["key_must_be_drained"]
    with pytest.raises(RegistryError, match="key_must_be_drained"):
        registry.apply(change)
    assert release_reserved(service, current)
    registry.apply(change)
    assert key_id not in {k.key_id for k in registry.view().keys}
    with pool_db.connection() as conn:
        lease = conn.execute(select(llm_key_leases)).mappings().one()
        assert lease["key_id"] == key_id
        assert lease["state"] == "released"


def test_deleted_key_cleans_its_binding_faults(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    bindings = {(b.key_id, b.model_id): b for b in registry.view().bindings}
    with pool_db.transaction() as conn:
        for key_id, model_id in [("key-a", "model-a"), ("key-b", "model-a")]:
            conn.execute(
                insert(llm_binding_faults).values(
                    key_id=key_id,
                    model_id=model_id,
                    binding_revision=bindings[key_id, model_id].binding_revision,
                    credential_version=1,
                    state="quota_exhausted",
                    state_revision=1,
                    fault_json="{}",
                    run_id="pool/fault",
                    attempt=1,
                    created_at=utcnow(),
                    updated_at=utcnow(),
                )
            )
    disable(registry)
    registry.apply(
        LlmConfigChange(expected_version=registry.view().version, delete_keys=["key-a"])
    )
    with pool_db.connection() as conn:
        faults = conn.execute(
            select(llm_binding_faults.c.key_id, llm_binding_faults.c.model_id)
        ).all()
    assert [tuple(f) for f in faults] == [("key-b", "model-a")]


def test_delete_key_and_model_together_removes_each_binding_once(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    registry.apply(initial_change())
    disable(registry)
    model = next(m for m in initial_change().models if m.model_id == "model-a")
    registry.apply(
        LlmConfigChange(
            expected_version=registry.view().version,
            models=[model.model_copy(update={"enabled": False})],
        )
    )
    change = LlmConfigChange(
        expected_version=registry.view().version,
        delete_keys=["key-a"],
        delete_models=["model-a"],
    )
    preview = registry.preview(change)
    identities = [(d.resource, d.key_id, d.model_id) for d in preview.changes]
    assert len(identities) == len(set(identities))
    assert sorted(identities) == [
        ("binding", "key-a", "model-a"),
        ("binding", "key-a", "model-b"),
        ("binding", "key-b", "model-a"),
        ("key", "key-a", None),
        ("model", None, "model-a"),
    ]
    registry.apply(change)
    after = registry.view()
    assert {(b.key_id, b.model_id) for b in after.bindings} == {("key-b", "model-c")}


@pytest.mark.parametrize(
    "extra",
    [
        {"delete_keys": ["key-a", "key-a"]},
        {"keys": [initial_change().keys[0]]},
        {"bindings": [initial_change().bindings[0]]},
        {"delete_bindings": [{"key_id": "key-a", "model_id": "model-b"}]},
    ],
)
def test_reject_conflicting_key_deletion_payload(extra):
    payload = {"expected_version": 0, "delete_keys": ["key-a"], **extra}
    with pytest.raises(ValidationError):
        LlmConfigChange.model_validate(payload)

