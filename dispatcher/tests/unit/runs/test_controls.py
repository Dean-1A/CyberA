"""Control delivery is retryable and fenced to one live attempt."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from dispatcher_contracts import AgentBudget, ExecutionPolicy
from fastapi.testclient import TestClient
from sqlalchemy import update

from agent_dispatcher.api.app import create_app
from agent_dispatcher.llm.registry import ModelRegistry
from agent_dispatcher.persistence import agent_run_attempts, utcnow
from agent_dispatcher.runs.rows import (
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherNotFound,
)
from agent_dispatcher.runs.service import RunService
from tests.fixtures.llm_pool import initial_change
from tests.fixtures.llm_pool import pool_db as disposable_pool_db

pool_db = disposable_pool_db


@pytest.fixture
def database(pool_db, config):
    ModelRegistry(pool_db, config).apply(initial_change())
    return pool_db


@pytest.fixture
def worker(database, config, run_spec):
    service = RunService(database, config)
    spec = run_spec.model_copy(
        update={"execution": ExecutionPolicy(agent_budget=AgentBudget())}
    )
    service.create(spec, client_id="cyber-agent")
    return service, service.claim_next("replica")


def enqueue(service, claimed, message="change direction"):
    return service.enqueue_control(
        claimed.run_id,
        "cyber-agent",
        "steer",
        message,
        expected_attempt=claimed.attempt,
    )


def test_poll_replays_until_exact_ack(worker):
    service, claimed = worker
    command = enqueue(service, claimed)
    for _ in range(2):  # The first HTTP response may have been lost.
        assert (
            service.poll_control(claimed.run_id, claimed.attempt, claimed.tool_token)
            == command
        )
    with pytest.raises(DispatcherConflict):
        service.ack_control(
            claimed.run_id, claimed.attempt, claimed.tool_token, "wrong-id"
        )
    service.ack_control(
        claimed.run_id, claimed.attempt, claimed.tool_token, command["id"]
    )
    service.ack_control(
        claimed.run_id, claimed.attempt, claimed.tool_token, command["id"]
    )
    assert (
        service.poll_control(claimed.run_id, claimed.attempt, claimed.tool_token)
        is None
    )
    newer = enqueue(service, claimed, "new command")
    with pytest.raises(DispatcherConflict):
        service.ack_control(
            claimed.run_id, claimed.attempt, claimed.tool_token, command["id"]
        )
    assert (
        service.poll_control(claimed.run_id, claimed.attempt, claimed.tool_token)
        == newer
    )


def test_pending_command_cannot_be_overwritten(worker):
    service, claimed = worker
    command = enqueue(service, claimed)
    with pytest.raises(DispatcherConflict, match="pending"):
        enqueue(service, claimed, "another command")
    assert (
        service.poll_control(claimed.run_id, claimed.attempt, claimed.tool_token)
        == command
    )


def test_control_requires_current_live_attempt(worker, database):
    service, claimed = worker
    command = enqueue(service, claimed)
    with pytest.raises(DispatcherAuthError):
        service.poll_control(claimed.run_id, claimed.attempt, "wrong-token")
    with pytest.raises(DispatcherNotFound):
        service.enqueue_control(claimed.run_id, "other-client", "stop", "stop")
    with pytest.raises(DispatcherConflict):
        service.enqueue_control(
            claimed.run_id, "cyber-agent", "stop", "stop", expected_attempt=2
        )
    with database.transaction() as conn:
        conn.execute(
            update(agent_run_attempts)
            .where(agent_run_attempts.c.run_id == claimed.run_id)
            .values(lease_expires_at=utcnow())
        )
    for operation in (
        lambda: service.poll_control(
            claimed.run_id, claimed.attempt, claimed.tool_token
        ),
        lambda: service.ack_control(
            claimed.run_id, claimed.attempt, claimed.tool_token, command["id"]
        ),
        lambda: enqueue(service, claimed),
    ):
        with pytest.raises(DispatcherConflict):
            operation()


def test_queued_run_has_no_control_target(database, config, run_spec):
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    with pytest.raises(DispatcherConflict):
        service.enqueue_control(run_spec.run_id, "cyber-agent", "stop", "stop")


def test_duplicate_ack_is_atomic(worker):
    service, claimed = worker
    command = enqueue(service, claimed)
    with ThreadPoolExecutor(max_workers=2) as threads:
        list(
            threads.map(
                lambda _: service.ack_control(
                    claimed.run_id, claimed.attempt, claimed.tool_token, command["id"]
                ),
                range(2),
            )
        )
    assert (
        service.poll_control(claimed.run_id, claimed.attempt, claimed.tool_token)
        is None
    )


def test_control_http_poll_and_ack_with_slash_run_id(worker, database, config):
    service, claimed = worker
    command = enqueue(service, claimed)
    path = f"/v1/runtime/runs/{claimed.run_id}/control"
    with TestClient(create_app(config, database=database)) as client:
        headers = {"Authorization": f"Bearer {claimed.tool_token}"}
        for _ in range(2):
            response = client.get(
                path, params={"attempt": claimed.attempt}, headers=headers
            )
            assert response.status_code == 200
            assert response.json() == command
        response = client.post(
            path + "/ack",
            json={"attempt": claimed.attempt, "control_id": command["id"]},
            headers=headers,
        )
        assert response.status_code == 200
        assert (
            client.get(
                path, params={"attempt": claimed.attempt}, headers=headers
            ).json()
            == {}
        )
