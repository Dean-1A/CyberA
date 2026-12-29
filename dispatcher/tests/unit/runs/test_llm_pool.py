"""新库基线：真实注册表 apply/claim/lease，不保留 YAML 或多副本模拟。"""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from dispatcher_contracts import canonical_sha256
from dispatcher_contracts.registry import LlmConfigChange
from sqlalchemy import select, update

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm.capacity import capacity
from agent_dispatcher.llm.registry import RegistryError
from agent_dispatcher.persistence import (
    agent_run_attempts,
)
from agent_dispatcher.persistence.tables import llm_key_leases, llm_keys
from agent_dispatcher.runs.rows import DispatcherConflict, DispatcherStateError
from agent_dispatcher.runs.service import RunService
from tests.fixtures.llm_pool import (
    SECRET_A,
    SECRET_B,
    claim,
    enqueue,
    key_change,
    occupancy,
    pool_config,
    release_reserved,
    service_for,
)
from tests.fixtures.llm_pool import pool_db as pool_db


def test_single_process_contended_claim_is_atomic_two_plus_three(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    for i in range(48):
        enqueue(service, run_spec, str(i))
    with ThreadPoolExecutor(max_workers=12) as executor:
        results = list(executor.map(lambda _: claim(service), range(48)))
    assert sum(c is not None for c in results) == 5
    assert occupancy(pool_db) == {"key-a": 2, "key-b": 3}
    with pool_db.connection() as conn:
        assert len(conn.execute(select(agent_run_attempts)).all()) == 5
        assert len(conn.execute(select(llm_key_leases)).all()) == 5


def test_full_model_head_and_bounded_scan_do_not_block_other_model(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    for i in range(70):
        enqueue(service, run_spec, str(i), "model-b")
    enqueue(service, run_spec, "available", "model-c")
    assert claim(service).llm_key_id == "key-a"
    assert claim(service).llm_key_id == "key-a"
    assert claim(service).run_id == "pool/available"
    assert len(service.get("pool/2").attempts) == 0


def test_replay_checks_original_spec_before_current_configuration(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    spec = enqueue(service, run_spec, "frozen")
    service.pool.registry.apply(key_change(service, enabled=False))
    assert not service.create(spec, client_id="cyber-agent")[1]
    assert service.get(spec.run_id).spec_sha256 == canonical_sha256(spec)
    with pytest.raises(DispatcherConflict):
        service.create(
            spec.model_copy(update={"llm_model_id": "model-b"}), client_id="cyber-agent"
        )


def test_disable_reduce_do_not_kill_rotation_requires_prior_drain(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    for i in range(2):
        enqueue(service, run_spec, str(i), "model-b")
    current = [claim(service), claim(service)]
    before = service.pool.profile(current[0])
    service.pool.registry.apply(key_change(service, concurrency_limit=1, enabled=False))
    assert occupancy(pool_db)["key-a"] == 2
    assert service.pool.profile(current[0]).env == before.env
    with pytest.raises(RegistryError, match="drained"):
        service.pool.registry.apply(key_change(service, api_key="new-dummy-credential"))
    for c in current:
        release_reserved(service, c)
    service.pool.registry.apply(
        key_change(service, api_key="new-dummy-credential", enabled=True)
    )
    assert service.pool.registry.view().keys[0].credential_version == 2
    assert service.pool.candidates(current[0].llm_route) == []


def test_cancel_expiry_restart_uncertain_and_idempotent_release(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "uncertain")
    current = claim(service)
    service.cancel(current.run_id, reason="test cancellation", client_id="cyber-agent")
    assert occupancy(pool_db)[current.llm_key_id] == 1
    service.pool.close_launches(current.run_id, 1)
    assert not service.pool.mark_process(current, "environment", {"nonce": "late"})
    assert not service.pool.stopped(current.run_id, 1, confirmed=False)
    restarted = RunService(pool_db, service.config)
    assert restarted.pool.lease(current.run_id, 1)["state"] == "uncertain"
    assert capacity(restarted.pool, "cyber-agent").effective_available == 4
    with ThreadPoolExecutor(max_workers=12) as executor:
        assert (
            sum(
                executor.map(
                    lambda _: restarted.pool.stopped(current.run_id, 1, confirmed=True),
                    range(24),
                )
            )
            == 1
        )
    assert sum(occupancy(pool_db).values()) == 0


def test_profile_is_attempt_copy_with_real_alias_and_safe_health_argv(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    registry = service.pool.registry
    registry.apply(
        LlmConfigChange.model_validate(
            dict(
                expected_version=1,
                bindings=[
                    dict(
                        key_id="key-a",
                        model_id="model-b",
                        upstream_model="model-b",
                        enabled=False,
                    )
                ],
            )
        )
    )
    registry.apply(
        LlmConfigChange.model_validate(
            dict(
                expected_version=2,
                bindings=[
                    dict(
                        key_id="key-a",
                        model_id="model-b",
                        upstream_model="vendor-alias-b",
                        enabled=True,
                    )
                ],
            )
        )
    )
    enqueue(service, run_spec, "alias", "model-b")
    current = claim(service)
    profile = service.pool.profile(current)
    assert profile.env["PI_MODEL"] == "vendor-alias-b"
    assert profile.env["PI_BASE_URL"] == "https://gateway.test/v1"
    assert profile.env["PI_API_KEY"] == SECRET_A
    assert profile.env["PI_CONTEXT_WINDOW"] == "10000"
    assert not service.config.worker_profiles["pi-primary"].env
    assert SECRET_A not in str(PiDriver().healthcheck(profile))
    assert SECRET_A not in service.pool.redact(json.dumps({"tool": SECRET_A}))


def test_apply_claim_interleave_commits_complete_snapshot_and_execution_is_unlocked(
    pool_db, config, run_spec, monkeypatch
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "race", "model-b")
    entered, proceed = Event(), Event()
    original = service.pool.registry._load

    def delayed_load():
        entered.set()
        assert proceed.wait(10)
        return original()

    monkeypatch.setattr(service.pool.registry, "_load", delayed_load)
    with ThreadPoolExecutor(max_workers=2) as executor:
        applying = executor.submit(
            service.pool.registry.apply, key_change(service, enabled=False)
        )
        assert entered.wait(10)
        claiming = executor.submit(claim, service)
        assert not claiming.done()
        proceed.set()
        assert applying.result().version == 2
        assert claiming.result() is None
    monkeypatch.setattr(service.pool.registry, "_load", original)
    service.pool.registry.apply(key_change(service, enabled=True))
    # 原冻结绑定仍未改变；执行准备不持 apply/claim 锁。
    current = claim(service)
    with ThreadPoolExecutor(max_workers=1) as executor:
        assert (
            executor.submit(service.pool.profile, current)
            .result(timeout=5)
            .env["PI_API_KEY"]
            == SECRET_A
        )
    assert service.pool.lock.acquire(blocking=False)
    service.pool.lock.release()


def test_commit_then_failed_snapshot_pauses_claim_until_actual_reload(
    pool_db, config, run_spec, monkeypatch
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "reload")
    original = service.pool.registry._load

    def fail():
        raise RuntimeError("dummy-failure")

    monkeypatch.setattr(service.pool.registry, "_load", fail)
    with pytest.raises(RegistryError, match="reload_required"):
        service.pool.registry.apply(key_change(service, display_name="committed"))
    assert service.pool.registry.view().version == 2
    assert service.pool.registry.admission_paused
    assert claim(service) is None
    monkeypatch.setattr(service.pool.registry, "_load", original)
    assert service.pool.registry.reload()
    assert service.pool.registry.snapshot.keys["key-a"]["display_name"] == "committed"
    assert claim(service)


def test_attempt_failure_rolls_back_key_and_lease(
    pool_db, config, run_spec, monkeypatch
):
    from sqlalchemy import event

    service = service_for(pool_db, config)
    enqueue(service, run_spec, "rollback")

    def fail(conn, cursor, statement, parameters, context, many):
        if statement.startswith("INSERT INTO agent_run_attempts"):
            raise RuntimeError("injected-attempt-failure")

    event.listen(pool_db.engine, "before_cursor_execute", fail)
    try:
        with pytest.raises(RuntimeError, match="injected"):
            claim(service)
    finally:
        event.remove(pool_db.engine, "before_cursor_execute", fail)
    assert sum(occupancy(pool_db).values()) == 0
    with pool_db.connection() as conn:
        assert not conn.execute(select(llm_key_leases)).first()
    assert claim(service)


def test_resume_fixed_model_environment_and_origin_serialization(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    parent = enqueue(service, run_spec, "parent", "model-b")
    first = claim(service)
    release_reserved(service, first)
    for suffix in ["child-a", "child-b"]:
        child = parent.model_copy(
            update={"run_id": "pool/" + suffix, "resume_session_from": parent.run_id}
        )
        service.create(child, client_id="cyber-agent")
    assert claim(service)
    assert claim(service) is None
    with pytest.raises(DispatcherStateError, match="identical model"):
        service.create(
            parent.model_copy(
                update={
                    "run_id": "pool/wrong",
                    "resume_session_from": parent.run_id,
                    "llm_model_id": "model-a",
                }
            ),
            client_id="cyber-agent",
        )
    with pytest.raises(DispatcherStateError, match="same runtime"):
        service.create(
            parent.model_copy(
                update={
                    "run_id": "pool/env",
                    "resume_session_from": parent.run_id,
                    "runtime": parent.runtime.model_copy(
                        update={"environment_key": "different"}
                    ),
                }
            ),
            client_id="cyber-agent",
        )


@pytest.mark.parametrize("change", ["runtime", "worker", "model", "mcp"])
def test_client_permissions_rechecked_before_reservation(
    pool_db, config, run_spec, change
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "permissions")
    client = service.config.clients["cyber-agent"]
    if change == "runtime":
        client.runtime_profiles = []
    elif change == "worker":
        client.worker_profiles = []
    elif change == "model":
        client.llm_models = []
    else:
        service.config.worker_profiles["pi-primary"].runtime_profiles = []
    assert claim(service) is None
    assert sum(occupancy(pool_db).values()) == 0
    assert service.get("pool/permissions").attempts == []


def test_in_use_mismatch_is_not_repaired_or_allocated(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "mismatch", "model-b")
    with pool_db.transaction() as conn:
        conn.execute(
            update(llm_keys).where(llm_keys.c.key_id == "key-a").values(in_use=1)
        )
    assert claim(service) is None
    assert occupancy(pool_db)["key-a"] == 1
    assert (
        next(
            m
            for m in capacity(service.pool, "cyber-agent").models
            if m.llm_model_id == "model-b"
        ).key_available
        == 0
    )


def test_capacity_uses_deduplicated_key_quotas(pool_db, config):
    service = service_for(pool_db, config)
    result = capacity(service.pool, "cyber-agent")
    assert result.key_capacity == 5
    assert result.effective_capacity == 5
    assert {m.llm_model_id: m.key_capacity for m in result.models} == {
        "model-a": 5,
        "model-b": 2,
        "model-c": 3,
    }


def test_direct_leases_recovery_namespace_and_idempotency(pool_db, config, monkeypatch):
    from datetime import timedelta

    from agent_dispatcher.persistence import utcnow

    service = service_for(pool_db, config)
    pool = service.pool
    route = pool.route("pi-primary", "model-b")
    identity, _, _ = pool.reserve_direct(route, "cyber-agent", 1)
    assert occupancy(pool_db)["key-a"] == 1
    with pool_db.transaction() as conn:
        conn.execute(
            update(llm_key_leases).values(
                lease_expires_at=utcnow() - timedelta(seconds=1)
            )
        )
    assert pool.recover_direct() == 0  # live request, even after deadline
    other = RunService(pool_db, pool_config(config, namespace="other"))
    assert not other.pool.release_direct(identity)
    assert other.pool.recover_direct() == 0

    def dead(pid, signal):
        raise ProcessLookupError()

    monkeypatch.setattr("agent_dispatcher.llm.pool.os.kill", dead)
    assert pool.recover_direct() == 1
    assert pool.recover_direct() == 0
    assert not pool.release_direct(identity)
    assert occupancy(pool_db)["key-a"] == 0


def test_direct_reserve_preserves_mismatch_guard_and_scan_leases(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    enqueue(service, run_spec, "scan", "model-b")
    scan = claim(service)
    assert not service.pool.release_direct(scan.run_id)
    assert service.pool.lease(scan.run_id, 1)["state"] == "reserved"
    with pool_db.transaction() as conn:
        conn.execute(
            update(llm_keys).where(llm_keys.c.key_id == "key-a").values(in_use=0)
        )
    route = service.pool.route("pi-primary", "model-b")
    assert service.pool.reserve_direct(route, "cyber-agent", 300) is None
    assert service.pool.lease(scan.run_id, 1)["state"] == "reserved"


def test_direct_http_requests_share_capacity_without_holding_pool_lock(
    pool_db, config, monkeypatch
):
    import httpx
    from fastapi import HTTPException

    from agent_dispatcher.llm import generation

    service = service_for(pool_db, config)
    entered, proceed = Event(), Event()

    def handler(request):
        if occupancy(pool_db)["key-a"] == 2:
            entered.set()
        assert proceed.wait(10)
        return httpx.Response(
            200,
            json={
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "report"}],
                    }
                ],
            },
        )

    monkeypatch.setattr(
        generation,
        "http_client",
        lambda: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    body = generation.GenerateRequest(
        model_id="model-b", system_prompt="report", user_message="evidence"
    )
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(generation.generate, service.pool, "cyber-agent", body)
            for _ in range(2)
        ]
        try:
            assert entered.wait(10)
            assert service.pool.lock.acquire(blocking=False)
            service.pool.lock.release()
            with pytest.raises(HTTPException) as error:
                generation.generate(service.pool, "cyber-agent", body)
            assert error.value.status_code == 429
        finally:
            proceed.set()
        assert [future.result()["text"] for future in futures] == ["report", "report"]
    assert occupancy(pool_db)["key-a"] == 0


def test_legacy_yaml_resource_and_pi_env_are_rejected(config):
    for field in ["llm_keys"]:
        with pytest.raises(ValueError):
            DispatcherConfig.model_validate(config.model_dump() | {field: {}})
    data = config.model_dump()
    data["worker_profiles"]["pi-primary"]["llm"] = {"model": "old", "key_ids": ["old"]}
    with pytest.raises(ValueError):
        DispatcherConfig.model_validate(data)
    data["worker_profiles"]["pi-primary"].pop("llm")
    data["worker_profiles"]["pi-primary"]["env"]["PI_API_KEY"] = SECRET_A
    with pytest.raises(ValueError):
        DispatcherConfig.model_validate(data)


def test_redaction_decrypts_once_per_registry_snapshot(pool_db, config, monkeypatch):
    service = service_for(pool_db, config)
    cipher = service.pool.registry.cipher
    calls = []
    original = cipher.decrypt

    def counting(*args):
        calls.append(args[0])
        return original(*args)

    monkeypatch.setattr(cipher, "decrypt", counting)
    event = {"stdout": SECRET_A, "nested": [{"key": SECRET_B}], "plain": "ok"}
    for _ in range(3):
        redacted = service.pool.redact_data(event)
    assert SECRET_A not in json.dumps(redacted) and SECRET_B not in json.dumps(redacted)
    assert sorted(calls) == ["key-a", "key-b"]
    # A new snapshot (rotation, new Key) is never served from the old cache.
    assert service.pool.registry.reload()
    calls.clear()  # reload itself decrypts to verify fingerprints
    service.pool.redact("x")
    assert sorted(calls) == ["key-a", "key-b"]
