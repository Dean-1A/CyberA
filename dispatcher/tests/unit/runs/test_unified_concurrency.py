import threading
from concurrent.futures import wait
from unittest.mock import Mock

from sqlalchemy import func, select

from agent_dispatcher.llm.capacity import capacity
from agent_dispatcher.persistence.tables import agent_run_attempts, agent_runs
from agent_dispatcher.runs.daemon import DispatcherDaemon
from tests.fixtures.llm_pool import (
    claim,  # noqa: F401
    enqueue,
    key_change,
    service_for,
)
from tests.fixtures.llm_pool import pool_db as pool_db


def test_three_runs_can_claim_without_a_deployment_override(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    for i in range(3):
        enqueue(service, run_spec, f"project/explore/{i}")
    claims = [claim(service) for _ in range(3)]
    assert all(claims)
    assert len({c.run_id for c in claims}) == 3
    current = capacity(service.pool, "cyber-agent")
    assert current.key_in_use == 3
    assert current.effective_available == 2


def test_three_claimed_runs_execute_concurrently(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    for i in range(3):
        enqueue(service, run_spec, f"parallel/{i}")
    daemon = DispatcherDaemon(service, config, Mock(), callbacks=Mock())
    lock = threading.Lock()
    started = []
    all_started, finish = threading.Event(), threading.Event()

    def execute(claimed, cancellation):
        with lock:
            started.append(claimed.run_id)
            if len(started) == 3:
                all_started.set()
        assert finish.wait(10)
        return "finished"

    daemon.executor.execute = execute
    try:
        daemon.tick()
        assert all_started.wait(2)
        assert len(daemon.futures) == 3
        assert all(not future.done() for future in daemon.futures)
    finally:
        finish.set()
        daemon.close()


def test_tick_defers_claims_while_executor_threads_are_saturated(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    for i in range(5):
        enqueue(service, run_spec, f"saturated/{i}")  # key-a(2)+key-b(3) threads
    daemon = DispatcherDaemon(service, config, Mock(), callbacks=Mock())
    release = threading.Event()
    executing = []

    def execute(claimed, cancellation):
        executing.append(claimed)
        assert release.wait(10)
        return "finished"

    daemon.executor.execute = execute
    try:
        daemon.tick()
        assert len(daemon.futures) == 5
        for i in range(5, 7):
            enqueue(service, run_spec, f"saturated/{i}")
        # Lease recovery frees the Key slots of the stuck attempts without the
        # executor threads finishing: claimable capacity exists again.
        for claimed in list(executing):
            assert service.pool.close_launches(claimed.run_id, claimed.attempt)
            assert service.pool.stopped(claimed.run_id, claimed.attempt, confirmed=True)

        daemon.tick()
        # The extra Runs stay queued: no attempt row, no lease clock running.
        assert len(daemon.futures) == 5
        with service.database.connection() as conn:
            queued = conn.execute(
                select(func.count())
                .select_from(agent_runs)
                .where(agent_runs.c.status == "queued")
            ).scalar()
            attempts = conn.execute(
                select(func.count()).select_from(agent_run_attempts)
            ).scalar()
        assert queued == 2
        assert attempts == 5

        release.set()
        wait(list(daemon.futures))
        daemon._reap()
        daemon.tick()
        assert len(daemon.futures) == 2
    finally:
        release.set()
        daemon.close()


def test_pool_follows_key_changes_without_restart_or_cancelling_work(pool_db, config):
    service = service_for(pool_db, config)
    daemon = DispatcherDaemon(service, config, Mock(), callbacks=Mock())
    started, finish = threading.Event(), threading.Event()

    def running():
        started.set()
        assert finish.wait(10)
        return "finished"

    future = daemon.pool.submit(running)
    daemon.futures[future] = (Mock(), Mock())
    try:
        assert started.wait(2)
        assert daemon._pool_size == 5
        service.pool.registry.apply(key_change(service, concurrency_limit=70))
        daemon._resize_pool()
        assert daemon._pool_size == 73
        assert capacity(service.pool, "cyber-agent").effective_capacity == 73
        assert daemon.pool.submit(lambda: "new work").result(timeout=2) == "new work"
        assert not future.done()
        service.pool.registry.apply(key_change(service, concurrency_limit=1))
        daemon._resize_pool()
        assert daemon._pool_size == 4
        assert not future.done()
    finally:
        finish.set()
        daemon.close()
    assert future.result() == "finished"
