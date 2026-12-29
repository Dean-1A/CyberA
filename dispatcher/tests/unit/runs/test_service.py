from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from dispatcher_contracts import (
    AttemptStatus,
    CallbackAck,
    CreateApprovalRequest,
    ResultSubmission,
    RunEvent,
    RunStatus,
    RunUsage,
)
from sqlalchemy import select, update

from agent_dispatcher.callbacks import CallbackDelivery
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.persistence import agent_run_attempts, utcnow
from agent_dispatcher.persistence.tables import callback_outbox
from agent_dispatcher.runs.rows import DispatcherConflict, DispatcherStateError
from agent_dispatcher.runs.service import RunService


def test_dispatcher_client_tokens_must_be_unique(config) -> None:
    payload = config.model_dump()
    payload["clients"]["duplicate"] = payload["clients"]["cyber-agent"]
    with pytest.raises(ValueError, match="must be unique"):
        DispatcherConfig.model_validate(payload)


def test_create_is_idempotent_and_different_spec_conflicts(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    first, created = service.create(run_spec, client_id="cyber-agent")
    second, created_again = service.create(run_spec, client_id="cyber-agent")
    assert created is True
    assert created_again is False
    assert second.id == first.id

    changed = run_spec.model_copy(
        update={
            "runtime": run_spec.runtime.model_copy(
                update={"environment_key": "cyber-agent/proj_other"}
            )
        }
    )
    with pytest.raises(DispatcherConflict):
        service.create(changed, client_id="cyber-agent")


def test_resume_session_from_must_be_owned_by_the_same_client(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    parent, _ = service.create(run_spec, client_id="cyber-agent")
    missing = run_spec.model_copy(
        update={
            "run_id": "proj_001/explore_conclude/i001",
            "resume_session_from": "proj_001/explore/missing",
        }
    )
    with pytest.raises(DispatcherStateError, match="owned by this client"):
        service.create(missing, client_id="cyber-agent")
    child = missing.model_copy(update={"resume_session_from": parent.id})
    resumed, created = service.create(child, client_id="cyber-agent")
    assert created is True
    assert resumed.id == child.run_id


def test_fenced_attempt_expires_and_reclaims(database, config, run_spec) -> None:
    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    first = service.claim_next("replica-a")
    assert first is not None and first.run_id == run.id
    running = service.heartbeat(
        run.id,
        first.attempt,
        first.token,
        status=AttemptStatus.RUNNING,
    )
    assert running.status is RunStatus.RUNNING

    with database.transaction() as conn:
        conn.execute(
            update(agent_run_attempts)
            .where(agent_run_attempts.c.run_id == run.id)
            .values(lease_expires_at=utcnow() - timedelta(seconds=1))
        )
    assert service.expire_leases() == 0  # 到期不是停止证明。
    from tests.fixtures.llm_pool import release_reserved

    release_reserved(service, first)
    assert service.expire_leases() == 1
    assert service.get(run.id).status is RunStatus.QUEUED
    with pytest.raises(DispatcherStateError, match="no longer active"):
        service.heartbeat(
            run.id,
            first.attempt,
            first.token,
        )

    from tests.fixtures.llm_pool import claim

    second = claim(service, "single-process")
    assert second is not None
    assert second.attempt == 2


def test_result_schema_and_callback_ack_are_idempotent(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("replica-a")
    assert claim is not None
    service.heartbeat(
        run.id,
        claim.attempt,
        claim.token,
        status=AttemptStatus.RUNNING,
    )

    with pytest.raises(DispatcherStateError, match="result schema rejected"):
        service.record_result(
            run.id,
            claim.attempt,
            claim.token,
            "submission-1",
            ResultSubmission(tool_name="submit_result", arguments={}),
        )

    result = ResultSubmission(
        tool_name="submit_result",
        arguments={"fact": "PoC crashes the vulnerable build", "poc_id": "poc-1"},
    )
    pending = service.record_result(
        run.id,
        claim.attempt,
        claim.token,
        "submission-1",
        result,
    )
    assert pending.status is RunStatus.RESULT_PENDING_ACK
    assert (
        service.record_result(
            run.id,
            claim.attempt,
            claim.token,
            "submission-1",
            result,
        ).status
        is RunStatus.RESULT_PENDING_ACK
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer callback-secret"
        return httpx.Response(200, json=CallbackAck(accepted=True).model_dump())

    delivery = CallbackDelivery(
        service,
        config,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert delivery.deliver_pending() == 1
    assert service.get(run.id).status is RunStatus.SUCCEEDED


def test_repairable_server_rejection_requeues_same_session(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("replica-a")
    assert claim is not None
    service.bind_attempt(claim, environment_id="env-1", session_id="session-1")
    service.record_result(
        run.id,
        claim.attempt,
        claim.token,
        "submission-1",
        ResultSubmission(
            tool_name="submit_result", arguments={"fact": "missing poc id"}
        ),
    )

    delivery = CallbackDelivery(
        service,
        config,
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _request: httpx.Response(
                    200,
                    json=CallbackAck(
                        accepted=False,
                        repairable=True,
                        message="poc_id is required",
                    ).model_dump(),
                )
            )
        ),
    )
    assert delivery.deliver_pending() == 1
    repaired = service.get(run.id)
    assert repaired.status is RunStatus.RETRY_WAIT
    assert repaired.attempts[0].session_id == "session-1"


def _run_with_pending_callback(database, config, run_spec):
    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("replica-a")
    assert claim is not None
    service.record_result(
        run.id,
        claim.attempt,
        claim.token,
        "submission-1",
        ResultSubmission(
            tool_name="submit_result", arguments={"fact": "PoC crashes", "poc_id": "poc-1"}
        ),
    )
    return service, run


@pytest.mark.parametrize(
    "status_code,error_code",
    [(404, "callback_result_missing"), (409, "callback_result_conflict")],
)
def test_explicit_business_errors_reject_callback_delivery(
    database, config, run_spec, status_code, error_code
) -> None:
    service, run = _run_with_pending_callback(database, config, run_spec)
    message = "callback result rejected"
    delivery = CallbackDelivery(
        service,
        config,
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _request: httpx.Response(
                    status_code,
                    json={"error": {"code": error_code, "message": message}},
                )
            )
        ),
    )
    assert delivery.deliver_pending() == 1
    failed = service.get(run.id)
    assert failed.status is RunStatus.FAILED
    assert failed.error_detail == message
    assert service.pending_callbacks() == []
    with service.database.connection() as conn:
        outbox_status = conn.execute(select(callback_outbox.c.status)).scalar_one()
    assert outbox_status == "rejected"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(
            409,
            json={
                "error": {
                    "code": "http_409",
                    "message": "Dispatcher namespace mismatch",
                }
            },
        ),
        httpx.Response(404, text="callback route is temporarily unavailable"),
        httpx.Response(503, json={"detail": "unavailable"}),
    ],
    ids=["namespace-conflict", "missing-route", "service-unavailable"],
)
def test_callback_retries_the_original_delivery_after_transport_recovery(
    database, config, run_spec, response
) -> None:
    service, run = _run_with_pending_callback(database, config, run_spec)
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return response
        return httpx.Response(200, json=CallbackAck(accepted=True).model_dump())

    delivery = CallbackDelivery(
        service,
        config,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert delivery.deliver_pending() == 0
    assert service.get(run.id).status is RunStatus.RESULT_PENDING_ACK
    with service.database.connection() as conn:
        attempts = conn.execute(select(callback_outbox.c.attempts)).scalar_one()
        status = conn.execute(select(callback_outbox.c.status)).scalar_one()
    assert attempts == 1
    assert status == "pending"
    with service.database.transaction() as conn:
        conn.execute(update(callback_outbox).values(next_attempt_at=utcnow()))
    assert delivery.deliver_pending() == 1
    assert service.get(run.id).status is RunStatus.SUCCEEDED
    assert requests[0].content == requests[1].content
    assert (
        requests[0].headers["X-Dispatcher-Delivery-Id"]
        == requests[1].headers["X-Dispatcher-Delivery-Id"]
    )


def test_callback_delivery_gives_up_at_attempt_cap(
    database, config, run_spec
) -> None:
    service, run = _run_with_pending_callback(database, config, run_spec)
    item = service.pending_callbacks()[0]

    def handler(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("cap must reject without posting")

    delivery = CallbackDelivery(
        service, config, client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    with service.database.transaction() as conn:
        conn.execute(
            update(callback_outbox)
            .where(callback_outbox.c.id == item["id"])
            .values(attempts=100)
        )
    assert delivery.deliver_pending() == 1
    assert service.get(run.id).status is RunStatus.FAILED
    with service.database.connection() as conn:
        outbox_status = conn.execute(select(callback_outbox.c.status)).scalar_one()
        last_error = conn.execute(select(callback_outbox.c.last_error)).scalar_one()
    assert outbox_status == "rejected"
    assert "abandoned" in last_error


def test_agent_events_stay_in_the_event_log(database, config, run_spec) -> None:
    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("replica-a")
    assert claim is not None
    service.append_events(
        run.id,
        claim.attempt,
        claim.token,
        [
            RunEvent(
                seq=0,
                kind="think",
                content="looking around",
                model="test-model",
                agent_id="pi:root",
                call_id="call-1",
                usage=RunUsage(
                    input_tokens=100,
                    output_tokens=20,
                    cache_read_tokens=400,
                    cache_write_tokens=10,
                ),
                recorded_at=datetime.now(timezone.utc),
            ),
            RunEvent(
                seq=1,
                kind="error",
                content="OpenAI API error (503): chat_admission_busy",
                model="test-model",
                agent_id="pi:root",
                is_error=True,
                recorded_at=datetime.now(timezone.utc),
            ),
        ],
    )
    assert service.pending_callbacks() == []
    stored = service.events(run.id, "cyber-agent")
    assert stored[0]["kind"] == "think"
    assert stored[0]["content"] == "looking around"
    assert stored[0]["model"] == "test-model"
    assert stored[0]["agent_id"] == "pi:root"
    assert stored[0]["call_id"] == "call-1"
    assert stored[0]["usage"]["cache_read_tokens"] == 400
    summary = service.get(run.id)
    assert summary.event_count == 2
    assert summary.model == "test-model"
    assert summary.usage.input_tokens == 100
    assert summary.usage.output_tokens == 20
    assert summary.usage.cache_read_tokens == 400
    assert summary.usage.cache_write_tokens == 10
    assert summary.usage.cache_hit_rate == 0.8


def test_heartbeat_does_not_clear_waiting_approval(database, config, run_spec) -> None:
    from agent_dispatcher.approvals import ApprovalService

    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("replica-a")
    assert claim is not None and claim.approval_token
    ApprovalService(database, config, service).request(
        claim.approval_token,
        CreateApprovalRequest(
            tool="Bash",
            command="curl https://example.com",
            tool_call_id="call-1",
            audit_reason="explicit curl",
        ),
    )
    heartbeated = service.heartbeat(
        run.id, claim.attempt, claim.token, status=AttemptStatus.RUNNING
    )
    assert heartbeated.status is RunStatus.WAITING_APPROVAL
    assert heartbeated.attempts[0].status is AttemptStatus.RUNNING
