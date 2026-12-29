from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import RuntimeKind
from docker.errors import APIError, NotFound
from requests.exceptions import ConnectionError, Timeout
from sqlalchemy import insert, select, update

from agent_dispatcher.config import DockerBackendConfig
from agent_dispatcher.llm.registry import ModelRegistry
from agent_dispatcher.persistence import environments, utcnow
from agent_dispatcher.persistence.tables import llm_key_leases, llm_keys
from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.docker.runtime import DockerRuntime
from agent_dispatcher.runtimes.pool_process import (
    PoolProcessController,
    stop_receipt_matches,
)
from tests.fixtures.llm_pool import initial_change, pool_db  # noqa: F401


@pytest.fixture
def rig(request, config, run_spec, monkeypatch):
    db = request.getfixturevalue("pool_db")
    cfg = config.model_copy(deep=True)
    cfg.namespace = "ops"
    cfg.docker = DockerBackendConfig()
    cfg.runtime_profiles["dast-local"].backend = RuntimeKind.DOCKER
    ModelRegistry(db, cfg).apply(initial_change())
    service = RunService(db, cfg)
    spec = run_spec.model_copy(
        update={
            "runtime": run_spec.runtime.model_copy(update={"kind": RuntimeKind.DOCKER})
        }
    )
    service.create(spec, client_id="cyber-agent")
    claimed = service.claim_next("ops-replica")
    assert claimed
    external = "a" * 64
    ref = {
        "environment_id": "env",
        "external_id": external,
        "nonce": "nonce",
        "directory": "/tmp/proof",
        "backend_identity": {"kind": "docker", "daemon_id": "daemon-A"},
    }
    now = utcnow()
    with db.transaction() as conn:
        conn.execute(
            insert(environments).values(
                id="env",
                namespace="ops",
                client_id="cyber-agent",
                environment_key_sha256="b" * 64,
                runtime_kind="docker",
                runtime_profile="dast-local",
                deployment_id=cfg.deployment_id,
                external_id=external,
                state="destroyed",
                spec_sha256="c" * 64,
                created_at=now,
                updated_at=now,
                last_used_at=now,
            )
        )
    assert service.pool.mark_process(claimed, "env", ref)
    service.cancel(
        claimed.run_id, "cyber-agent", "project complete", environment_action="destroy"
    )
    client = Mock()
    client.info.return_value = {"ID": "daemon-A"}
    client.api.inspect_container.side_effect = NotFound("gone")
    client.containers.get.side_effect = NotFound("gone")
    runtime = DockerRuntime(db, cfg, client=client)
    executor = RunExecutor(service, cfg, runtime)
    # Isolate the fallback: the container-local stop receipt is unavailable.
    monkeypatch.setattr(PoolProcessController, "confirm_stop", lambda *a, **k: None)
    return SimpleNamespace(
        db=db,
        cfg=cfg,
        service=service,
        claimed=claimed,
        client=client,
        runtime=runtime,
        executor=executor,
        ref=ref,
    )


def occupied(rig):
    with rig.db.connection() as conn:
        return conn.execute(
            select(llm_keys.c.in_use).where(llm_keys.c.key_id == rig.claimed.llm_key_id)
        ).scalar_one()


def test_destroyed_container_releases_and_persists_proof_once(rig):
    assert occupied(rig) == 1
    assert rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    row = rig.service.pool.lease(rig.claimed.run_id, 1)
    assert row["state"] == "released"
    assert row["process_ref"]["receipt"]["proof"] == "container_deleted"
    assert row["process_ref"]["receipt"]["backend_identity"]["daemon_id"] == "daemon-A"
    assert occupied(rig) == 0
    assert not rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    assert occupied(rig) == 0


@pytest.mark.parametrize(
    "failure",
    [Timeout("offline"), ConnectionError("offline"), APIError("server failure")],
)
def test_unreachable_backend_never_counts_as_deletion(rig, failure):
    rig.client.api.inspect_container.side_effect = failure
    assert not rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    row = rig.service.pool.lease(rig.claimed.run_id, 1)
    assert row["state"] == "uncertain" and occupied(rig) == 1
    assert row["process_ref"]["last_stop_error"]["reason"].startswith(
        "container_proof:"
    )


@pytest.mark.parametrize("state", ["running", "exited", "paused"])
def test_existing_container_including_stopped_is_not_terminal_proof(rig, state):
    rig.client.api.inspect_container.side_effect = None
    rig.client.api.inspect_container.return_value = {"State": {"Status": state}}
    assert not rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    assert occupied(rig) == 1


def test_wrong_daemon_and_daemon_change_do_not_release(rig):
    rig.client.info.return_value = {"ID": "different"}
    assert not rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    rig.client.api.inspect_container.assert_not_called()
    rig.client.info.side_effect = [{"ID": "daemon-A"}, {"ID": "different"}]
    assert not rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    assert occupied(rig) == 1


def test_legacy_without_backend_binding_stays_uncertain(rig):
    legacy = {k: v for k, v in rig.ref.items() if k != "backend_identity"}
    with rig.db.transaction() as conn:
        conn.execute(
            update(llm_key_leases)
            .where(llm_key_leases.c.run_id == rig.claimed.run_id)
            .values(process_ref=legacy)
        )
    assert not rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    rig.client.api.inspect_container.assert_not_called()
    assert occupied(rig) == 1


def test_namespace_and_short_container_id_cannot_authorize_release(rig):
    foreign = DockerRuntime(
        rig.db, rig.cfg.model_copy(update={"namespace": "test"}), client=rig.client
    )
    with pytest.raises(LookupError):
        foreign.confirm_environment_destroyed(rig.ref)
    with pytest.raises(ValueError):
        rig.runtime.confirm_environment_destroyed({**rig.ref, "external_id": "aaaa"})
    assert occupied(rig) == 1


def test_old_incarnation_proof_never_inspects_or_stops_replacement(rig):
    with rig.db.transaction() as conn:
        conn.execute(
            update(environments)
            .where(environments.c.id == "env")
            .values(external_id="d" * 64, state="active")
        )
    assert rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    rig.client.api.inspect_container.assert_called_once_with("a" * 64)
    rig.client.containers.get.assert_not_called()


def test_restart_after_deletion_before_release_recovers(rig):
    # Simulate crash after the Docker delete but before the database release.
    assert rig.service.pool.close_launches(rig.claimed.run_id, 1)
    with rig.db.transaction() as conn:
        conn.execute(
            update(llm_key_leases)
            .where(llm_key_leases.c.run_id == rig.claimed.run_id)
            .values(lease_expires_at=utcnow() - timedelta(seconds=1))
        )
    restarted = RunExecutor(RunService(rig.db, rig.cfg), rig.cfg, rig.runtime)
    assert restarted.confirm_lease_stop(rig.claimed.run_id, 1, recovery=True)
    assert occupied(rig) == 0


def test_concurrent_recovery_does_not_double_decrement(rig):
    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(
            pool.map(
                lambda _: rig.executor.confirm_lease_stop(rig.claimed.run_id, 1),
                range(12),
            )
        )
    assert sum(outcomes) == 1
    assert occupied(rig) == 0


def test_saved_process_receipt_survives_container_deletion(rig):
    receipt = {
        "state": "stopped",
        "proof": "reaped_all",
        "nonce": "nonce",
        "environment": "a" * 64,
        "pid": 123,
        "starttime": "99",
        "boot_id": "boot",
    }
    ref = {
        **rig.ref,
        "identity": {"pid": 123, "starttime": "99", "boot_id": "boot"},
        "receipt": receipt,
    }
    assert stop_receipt_matches(ref, receipt)
    assert not stop_receipt_matches(ref, {**receipt, "nonce": "foreign"})
    assert not stop_receipt_matches(ref, {**receipt, "pid": 321})
    with rig.db.transaction() as conn:
        conn.execute(
            update(llm_key_leases)
            .where(llm_key_leases.c.run_id == rig.claimed.run_id)
            .values(process_ref=ref)
        )
    assert rig.executor.confirm_lease_stop(rig.claimed.run_id, 1)
    rig.client.info.assert_not_called()
    rig.client.api.inspect_container.assert_not_called()


def test_backend_identity_is_collected_before_process_launch(rig):
    identity = rig.runtime.process_backend_identity(rig.runtime.handle("env"))
    assert identity == rig.ref["backend_identity"]


def test_destroy_network_error_does_not_mark_environment_destroyed(rig):
    with rig.db.transaction() as conn:
        conn.execute(
            update(environments)
            .where(environments.c.id == "env")
            .values(state="active")
        )
    rig.client.containers.get.side_effect = ConnectionError("daemon unavailable")
    with pytest.raises(ConnectionError):
        rig.runtime.destroy(rig.runtime.handle("env"))
    assert rig.runtime.get("env").state.value == "active"
