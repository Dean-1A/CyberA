"""Two control planes share tables and credentials, but never execution ownership."""

from datetime import timedelta
from unittest.mock import Mock

import httpx
import pytest
from dispatcher_contracts import ResultSubmission
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from agent_dispatcher.api.app import create_app
from agent_dispatcher.approvals.service import ApprovalService
from agent_dispatcher.callbacks.delivery import CallbackDelivery
from agent_dispatcher.persistence import agent_run_attempts, callback_outbox, utcnow
from agent_dispatcher.persistence.tables import llm_keys
from agent_dispatcher.runs.daemon import DispatcherDaemon
from agent_dispatcher.runs.rows import DispatcherNotFound, DispatcherStateError
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.managed import (
    ExternalEnvironment,
    ManagedExecutionRuntime,
)
from agent_dispatcher.runtimes.router import RuntimeRouter
from tests.fixtures.llm_pool import initial_change, pool_db  # noqa: F401


@pytest.fixture
def database(request, config):
    from agent_dispatcher.llm.registry import ModelRegistry

    db = request.getfixturevalue("pool_db")
    ModelRegistry(db, config).apply(initial_change())
    return db


def planes(database, config):
    return tuple(
        RunService(database, config.model_copy(update={"namespace": name}))
        for name in ("ops", "test")
    )


def enqueue(service, spec, name):
    spec = spec.model_copy(update={"run_id": f"namespace/{name}"})
    service.create(spec, client_id="cyber-agent")
    return spec


def claim(service):
    for _ in range(3):
        if result := service.claim_next("replica"):
            return result
    return None


def submit(service, attempt):
    service.record_result(
        attempt.run_id,
        attempt.attempt,
        attempt.token,
        "submission",
        ResultSubmission(tool_name="submit_result", arguments={"fact": "done"}),
    )
    return service.pending_callbacks()[0]


def test_claim_reads_events_cancel_and_resume_are_scoped(database, config, run_spec):
    ops, test = planes(database, config)
    a = enqueue(ops, run_spec, "ops")
    b = enqueue(test, run_spec, "test")
    assert claim(test).run_id == b.run_id
    assert claim(ops).run_id == a.run_id
    # Client reads span namespaces that share the database.
    assert {run.id for run in test.get_many([a.run_id, b.run_id], client_id="cyber-agent")} == {
        a.run_id,
        b.run_id,
    }
    assert test.get(a.run_id, client_id="cyber-agent").id == a.run_id
    assert test.events(a.run_id, "cyber-agent") == []
    for action in (
        lambda: test.cancel(a.run_id, "cyber-agent", "wrong environment"),
        lambda: test.append_system_event(a.run_id, 1, kind="error", content="wrong"),
    ):
        with pytest.raises(DispatcherNotFound):
            action()
    with pytest.raises(DispatcherStateError):
        test.create(
            b.model_copy(
                update={"run_id": "namespace/resume", "resume_session_from": a.run_id}
            ),
            client_id="cyber-agent",
        )


def test_capacity_reports_shared_key_quota_without_a_local_override(
    database, config, run_spec
):
    from agent_dispatcher.llm.capacity import capacity

    ops, test = planes(database, config)
    enqueue(ops, run_spec, "ops-capacity")
    assert claim(ops) is not None
    ops_capacity = capacity(ops.pool, "cyber-agent")
    test_capacity = capacity(test.pool, "cyber-agent")
    assert ops_capacity.effective_available == test_capacity.effective_available == 4
    assert test_capacity.key_in_use == ops_capacity.key_in_use == 1
    assert test_capacity.key_available == ops_capacity.key_available
    assert test_capacity.effective_available == test_capacity.key_available


def test_callback_queue_and_ack_cannot_cross_namespaces(database, config, run_spec):
    ops, test = planes(database, config)
    spec = enqueue(ops, run_spec, "callback")
    item = submit(ops, claim(ops))
    assert test.pending_callbacks() == []
    test.mark_callback_retry(item["id"], "wrong url", 100)
    for action in (
        lambda: test.mark_callback_delivered(item["id"]),
        lambda: test.reject_callback(item["id"], repairable=False, message="wrong"),
    ):
        with pytest.raises(DispatcherNotFound):
            action()
    with database.connection() as conn:
        row = (
            conn.execute(
                select(callback_outbox).where(callback_outbox.c.id == item["id"])
            )
            .mappings()
            .one()
        )
        assert row["attempts"] == 0 and row["status"] == "pending"
    requests = []

    def receive(request):
        requests.append(request)
        return httpx.Response(200, json={"accepted": True})

    with httpx.Client(transport=httpx.MockTransport(receive)) as client:
        assert CallbackDelivery(test, test.config, client=client).deliver_pending() == 0
        assert CallbackDelivery(ops, ops.config, client=client).deliver_pending() == 1
    assert requests[0].headers["X-Dispatcher-Namespace"] == "ops"
    assert ops.get(spec.run_id).status.value == "succeeded"


def test_recovery_is_scoped_but_key_quota_is_global(database, config, run_spec):
    # Only one global slot. Separate namespaces must not multiply its allowance.
    with database.transaction() as conn:
        conn.execute(update(llm_keys).values(enabled=0))
        conn.execute(
            update(llm_keys)
            .where(llm_keys.c.key_id == "key-a")
            .values(enabled=1, concurrency_limit=1)
        )
    ops, test = planes(database, config)
    spec = enqueue(ops, run_spec, "quota-ops")
    enqueue(test, run_spec, "quota-test")
    attempt = claim(ops)
    assert attempt is not None
    assert claim(test) is None
    from agent_dispatcher.persistence.tables import llm_key_leases

    with database.transaction() as conn:
        conn.execute(
            update(llm_key_leases)
            .where(llm_key_leases.c.run_id == spec.run_id)
            .values(lease_expires_at=utcnow() - timedelta(seconds=1))
        )
        conn.execute(
            update(agent_run_attempts)
            .where(agent_run_attempts.c.run_id == spec.run_id)
            .values(lease_expires_at=utcnow() - timedelta(seconds=1))
        )
    daemon = DispatcherDaemon(test, test.config, Mock())
    daemon.executor.confirm_lease_stop = Mock()
    daemon._recover_pool()
    daemon.executor.confirm_lease_stop.assert_not_called()
    assert test.expire_leases() == 0
    assert ops.get(spec.run_id).status.value == "provisioning"
    daemon.pool.shutdown()
    daemon.callbacks.close()


class Runtime(ManagedExecutionRuntime):
    def _ensure_external(
        self, client_id, identity, profile, spec, existing_external_id
    ):
        return ExternalEnvironment(existing_external_id or identity, "active", {})

    def _stop_external(self, external_id):
        raise AssertionError("foreign resource touched")

    def _destroy_external(self, external_id):
        raise AssertionError("foreign resource touched")

    def close(self):
        pass


def test_environment_reuse_and_destructive_operations_are_scoped(
    database, config, run_spec
):
    ops, test = planes(database, config)
    a, b = Runtime(database, ops.config), Runtime(database, test.config)
    ha = a.ensure("cyber-agent", run_spec.runtime)
    hb = b.ensure("cyber-agent", run_spec.runtime)
    assert ha.id != hb.id and ha.external_id != hb.external_id
    assert a.ensure("cyber-agent", run_spec.runtime).id == ha.id
    router = RuntimeRouter(database, b, namespace="test")
    for action in (
        lambda: b.get(ha.id),
        lambda: b.destroy(ha),
        lambda: b.stop(ha),
        lambda: router.destroy(ha),
    ):
        with pytest.raises(LookupError):
            action()


def test_api_rejects_missing_or_wrong_namespace(database, config, run_spec):
    cfg = config.model_copy(update={"namespace": "ops"})
    with TestClient(create_app(cfg, database=database)) as client:
        for headers in ({}, {"X-Dispatcher-Namespace": "test"}):
            response = client.post(
                "/v1/runs",
                json={"spec": run_spec.model_dump(mode="json")},
                headers={"Authorization": "Bearer client-secret", **headers},
            )
            assert response.status_code == 409
        response = client.post(
            "/v1/runs",
            json={"spec": run_spec.model_dump(mode="json")},
            headers={
                "Authorization": "Bearer client-secret",
                "X-Dispatcher-Namespace": "ops",
            },
        )
        assert response.status_code == 201


def test_approval_reads_span_namespaces_but_decisions_stay_scoped(
    database, config, run_spec
):
    from dispatcher_contracts import ApprovalDecisionRequest, CreateApprovalRequest

    ops, test = planes(database, config)
    enqueue(ops, run_spec, "approval")
    attempt = claim(ops)
    a = ApprovalService(database, ops.config, ops)
    b = ApprovalService(database, test.config, test)
    approval = a.request(
        attempt.approval_token,
        CreateApprovalRequest(
            tool="bash", tool_call_id="call", command="echo hello", rationale="test"
        ),
    )
    # Client reads span namespaces that share the database.
    assert [item.id for item in b.pending("cyber-agent")] == [approval.id]
    assert b.get_for_client("cyber-agent", approval.id).id == approval.id
    assert b.history("cyber-agent", [attempt.run_id]) == []
    # Decisions still belong to the owning environment.
    with pytest.raises(DispatcherNotFound):
        b.decide(
            "cyber-agent",
            approval.id,
            ApprovalDecisionRequest(approved=False, decided_by="wrong"),
        )
    assert a.get_for_client("cyber-agent", approval.id).status.value == "pending"
