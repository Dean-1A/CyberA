import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select

from agent_dispatcher.persistence.tables import llm_key_leases
from tests.fixtures.llm_pool import (
    claim,
    enqueue,
    occupancy,
    service_for,
)
from tests.fixtures.llm_pool import (
    pool_db as disposable_pool_db,
)

pool_db = disposable_pool_db


@pytest.fixture(autouse=True)
def require_disposable_mysql():
    assert os.environ.get("LLM_POOL_TEST_MYSQL"), (
        "use check-model-registry.sh mysql; no SQLite substitution"
    )


def test_mysql57_registry_table_baseline(pool_db):
    from sqlalchemy import inspect

    with pool_db.connection() as conn:
        assert str(conn.exec_driver_sql("SELECT VERSION()").scalar_one()).startswith(
            "5.7."
        )
    inspector = inspect(pool_db.engine)
    assert {
        name for name in inspector.get_table_names() if name.startswith("llm_")
    } == {
        "llm_keys",
        "llm_models",
        "llm_key_models",
        "llm_key_leases",
        "llm_config_state",
        "llm_binding_faults",
    }
    columns = {c["name"]: c for c in inspector.get_columns("llm_keys")}
    assert columns["secret_ciphertext"]["type"].length == 8192
    assert columns["created_at"]["type"].fsp == 6
    assert all(c["comment"] for c in columns.values())
    assert not any(
        i["name"] == "uniq_llm_keys_fingerprint"
        for i in inspector.get_indexes("llm_keys")
    )


def test_mysql57_last_slot_and_concurrent_idempotent_release(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    for i in range(10):
        enqueue(service, run_spec, str(i))
    first, second = claim(service), claim(service)
    assert first and second
    contenders = [service for _ in range(8)]
    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(lambda s: claim(s, f"replica-{id(s)}"), contenders))
    assert sum(r is not None for r in results) == 3
    assert sum(occupancy(pool_db).values()) == 5
    service.pool.close_launches(first.run_id, first.attempt)
    with ThreadPoolExecutor(max_workers=8) as workers:
        releases = list(
            workers.map(
                lambda _: service.pool.stopped(
                    first.run_id, first.attempt, confirmed=True
                ),
                range(8),
            )
        )
    assert sum(releases) == 1
    assert sum(occupancy(pool_db).values()) == 4
    with pool_db.connection() as conn:
        assert (
            len(
                conn.execute(
                    select(llm_key_leases).where(llm_key_leases.c.state != "released")
                ).all()
            )
            == 4
        )


def test_mysql57_heartbeat_renews_attempt_and_key_in_one_transaction(
    pool_db, config, run_spec, monkeypatch
):
    from datetime import timedelta
    from threading import Barrier

    from sqlalchemy import event

    from agent_dispatcher.persistence import agent_run_attempts, utcnow

    service = service_for(pool_db, config)
    enqueue(service, run_spec, "atomic-renew")
    current = claim(service)
    original = service.pool.lease(current.run_id, 1)["lease_expires_at"]
    renewal_time = utcnow() + timedelta(seconds=2)
    monkeypatch.setattr("agent_dispatcher.runs.service.utcnow", lambda: renewal_time)
    updated = Barrier(2, timeout=10)
    observed = Barrier(2, timeout=10)

    def pause_after_key_update(conn, cursor, statement, parameters, context, many):
        if statement.startswith("UPDATE llm_key_leases SET lease_expires_at="):
            updated.wait()
            observed.wait()

    event.listen(pool_db.engine, "after_cursor_execute", pause_after_key_update)
    try:
        with ThreadPoolExecutor(max_workers=1) as workers:
            renewal = workers.submit(
                service.heartbeat, current.run_id, 1, current.token
            )
            updated.wait()
            try:
                with pool_db.connection() as conn:
                    attempt_expiry, key_expiry = conn.execute(
                        select(
                            agent_run_attempts.c.lease_expires_at,
                            llm_key_leases.c.lease_expires_at,
                        ).join(
                            llm_key_leases,
                            (llm_key_leases.c.run_id == agent_run_attempts.c.run_id)
                            & (
                                llm_key_leases.c.attempt == agent_run_attempts.c.attempt
                            ),
                        )
                    ).one()
                assert attempt_expiry == key_expiry == original
            finally:
                observed.wait()
            renewal.result(timeout=10)
    finally:
        event.remove(pool_db.engine, "after_cursor_execute", pause_after_key_update)
    attempt = service.get(current.run_id).attempts[0]
    assert (
        attempt.lease_expires_at.replace(tzinfo=None)
        == service.pool.lease(current.run_id, 1)["lease_expires_at"]
    )
    assert attempt.lease_expires_at.replace(tzinfo=None) > original


def test_mysql57_recovery_rechecks_stale_selection_after_heartbeat(
    pool_db, config, run_spec, monkeypatch
):
    from datetime import timedelta
    from threading import Barrier

    from sqlalchemy import update

    from agent_dispatcher.persistence import utcnow
    from agent_dispatcher.runs.daemon import DispatcherDaemon
    from agent_dispatcher.runtimes.pool_process import PoolProcessController

    service = service_for(pool_db, config)
    enqueue(service, run_spec, "stale-recovery")
    current = claim(service)
    assert service.pool.mark_process(current, "env", {"nonce": "local-only"})
    # Reproduce an expired key snapshot (including pre-fix split renewals).
    with pool_db.transaction() as conn:
        conn.execute(
            update(llm_key_leases).values(
                lease_expires_at=utcnow() - timedelta(seconds=1)
            )
        )
    selected = Barrier(2, timeout=10)
    renewed = Barrier(2, timeout=10)
    stops = []

    class Runtime:
        def handle(self, environment_id):
            return environment_id

    def stop(*args):
        stops.append(args)
        return None

    monkeypatch.setattr(PoolProcessController, "confirm_stop", stop)
    daemon = DispatcherDaemon(service, service.config, Runtime())
    original = daemon.executor.confirm_lease_stop

    def after_selection(*args, **kwargs):
        selected.wait()
        renewed.wait()
        return original(*args, **kwargs)

    monkeypatch.setattr(daemon.executor, "confirm_lease_stop", after_selection)
    try:
        with ThreadPoolExecutor(max_workers=1) as workers:
            recovery = workers.submit(daemon._recover_pool)
            selected.wait()
            try:
                service.heartbeat(current.run_id, 1, current.token)
            finally:
                renewed.wait()
            recovery.result(timeout=10)
        assert stops == []
        assert service.pool.lease(current.run_id, 1)["state"] == "running"
        assert sum(occupancy(pool_db).values()) == 1
        assert len(service.get(current.run_id).attempts) == 1
    finally:
        daemon.pool.shutdown(wait=True)
        daemon.callbacks.close()


def test_mysql57_recovery_wins_and_heartbeat_cannot_partially_renew(
    pool_db, config, run_spec
):
    from agent_dispatcher.runs.rows import DispatcherStateError

    service = service_for(pool_db, config)
    enqueue(service, run_spec, "closed-renewal")
    current = claim(service)
    expiry = service.get(current.run_id).attempts[0].lease_expires_at
    assert service.pool.close_launches(current.run_id, 1)
    with pytest.raises(DispatcherStateError, match="LLM lease is no longer active"):
        service.heartbeat(current.run_id, 1, current.token)
    assert service.get(current.run_id).attempts[0].lease_expires_at == expiry
    assert service.pool.lease(current.run_id, 1)["state"] == "releasing"
    assert sum(occupancy(pool_db).values()) == 1


def test_mysql57_run_reads_keep_explicit_lock_choice(pool_db, config, run_spec):
    from threading import Event

    from sqlalchemy import event

    from agent_dispatcher.runs.rows import run_row

    service = service_for(pool_db, config)
    spec = enqueue(service, run_spec, "row-lock-boundary")
    attempted, acquired = Event(), Event()

    def read(lock):
        with pool_db.transaction() as conn:
            if lock:
                def before_execute(conn, cursor, statement, parameters, context, many):
                    if "FOR UPDATE" in statement:
                        attempted.set()
                event.listen(conn, "before_cursor_execute", before_execute)
            value = run_row(conn, spec.run_id, config.namespace, lock=lock)
            if lock:
                acquired.set()
            return value["id"]

    with ThreadPoolExecutor(max_workers=2) as workers:
        with pool_db.transaction() as conn:
            run_row(conn, spec.run_id, config.namespace)
            assert workers.submit(read, False).result(timeout=10) == spec.run_id
            locked = workers.submit(read, True)
            assert attempted.wait(timeout=10)
            assert not acquired.wait(timeout=0.1)
        assert locked.result(timeout=10) == spec.run_id
        assert acquired.is_set()


def test_mysql57_concurrent_event_writers_allocate_unique_sequences(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    spec = enqueue(service, run_spec, "event-sequence-boundary")

    def append(index):
        service.append_system_event(spec.run_id, 0, kind="phase", content=f"writer-{index}")

    with ThreadPoolExecutor(max_workers=8) as workers:
        list(workers.map(append, range(16)))
    events = service.events(spec.run_id, "cyber-agent")
    assert [event["seq"] for event in events] == list(range(16))
    assert {event["content"] for event in events} == {f"writer-{index}" for index in range(16)}


def test_mysql57_gets_do_not_recover_direct_leases_but_daemon_tick_does(pool_db, config, monkeypatch):
    from datetime import timedelta
    from unittest.mock import Mock

    from fastapi.testclient import TestClient
    from sqlalchemy import update

    from agent_dispatcher.api import create_app
    from agent_dispatcher.llm import leases
    from agent_dispatcher.persistence import utcnow
    from agent_dispatcher.runs.daemon import DispatcherDaemon

    service = service_for(pool_db, config)
    route = service.pool.route("pi-primary", "model-b")
    identity, _, _ = service.pool.reserve_direct(route, "cyber-agent", 1)
    with pool_db.transaction() as conn:
        conn.execute(update(llm_key_leases).where(llm_key_leases.c.run_id == identity).values(
            lease_expires_at=utcnow() - timedelta(seconds=1)))

    def dead(pid, signal):
        raise ProcessLookupError()

    monkeypatch.setattr(leases.os, "kill", dead)
    with TestClient(create_app(config, database=pool_db)) as client:
        for path, token in [
            ("/v1/admin/llm/leases", "dummy-admin-token-only"),
            ("/v1/admin/llm/status", "dummy-admin-token-only"),
            ("/v1/llm/models", "client-secret"),
            ("/v1/llm/capacity", "client-secret"),
        ]:
            response = client.get(path, headers={"Authorization": "Bearer " + token})
            assert response.status_code == 200, response.text
        assert occupancy(pool_db)["key-a"] == 1
        daemon = DispatcherDaemon(client.app.state.run_service, config, Mock(), callbacks=Mock())
        try:
            daemon.tick()
            assert occupancy(pool_db)["key-a"] == 0
            daemon.tick()
            assert occupancy(pool_db)["key-a"] == 0
        finally:
            daemon.close()
        visible = client.get("/v1/admin/llm/leases", headers={"Authorization": "Bearer dummy-admin-token-only"})
        assert visible.json()["leases"][0]["state"] == "released"
        assert "process_ref" not in visible.text


@pytest.mark.parametrize("field,value", [
    ("namespace", "another-namespace"), ("host", "another-host"),
    ("host_node", "another-machine"), ("pid_scope", "another-pid-namespace"),
    ("pid", 0), ("pid", "123"),
])
def test_mysql57_expired_direct_lease_retains_quota_for_unproven_owner(pool_db, config, monkeypatch, field, value):
    from datetime import timedelta

    from sqlalchemy import update

    from agent_dispatcher.llm import leases
    from agent_dispatcher.persistence import utcnow

    service = service_for(pool_db, config)
    identity, _, _ = service.pool.reserve_direct(service.pool.route("pi-primary", "model-b"), "cyber-agent", 1)
    with pool_db.transaction() as conn:
        row = conn.execute(select(llm_key_leases).where(llm_key_leases.c.run_id == identity)).mappings().one()
        conn.execute(update(llm_key_leases).where(llm_key_leases.c.run_id == identity).values(
            lease_expires_at=utcnow() - timedelta(seconds=1), process_ref={**row["process_ref"], field: value}))

    def dead(pid, signal):
        raise ProcessLookupError()

    monkeypatch.setattr(leases.os, "kill", dead)
    assert not service.pool.release_direct(identity, orphan=True)
    assert service.pool.recover_direct() == 0
    assert occupancy(pool_db)["key-a"] == 1


def test_mysql57_direct_reservation_failure_rolls_back_quota_and_lease(pool_db, config, monkeypatch):
    from sqlalchemy import event

    service = service_for(pool_db, config)

    def fail_lease_insert(conn, cursor, statement, parameters, context, many):
        if statement.startswith("INSERT INTO llm_key_leases"):
            raise RuntimeError("injected lease persistence failure")

    event.listen(pool_db.engine, "before_cursor_execute", fail_lease_insert)
    try:
        with pytest.raises(RuntimeError, match="injected"):
            service.pool.reserve_direct(service.pool.route("pi-primary", "model-b"), "cyber-agent", 1)
    finally:
        event.remove(pool_db.engine, "before_cursor_execute", fail_lease_insert)
    assert sum(occupancy(pool_db).values()) == 0
    with pool_db.connection() as conn:
        assert conn.execute(select(llm_key_leases)).first() is None
