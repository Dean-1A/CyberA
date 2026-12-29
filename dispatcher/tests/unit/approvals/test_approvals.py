from __future__ import annotations

import pytest
from dispatcher_contracts import (
    ApprovalDecisionRequest,
    ApprovalStatus,
    CreateApprovalRequest,
    RunStatus,
)

from agent_dispatcher.approvals import ApprovalService, EgressClassifier
from agent_dispatcher.runs.rows import DispatcherConflict
from agent_dispatcher.runs.service import RunService


def create_claim(database, config, run_spec):
    runs = RunService(database, config)
    run, _ = runs.create(run_spec, client_id="cyber-agent")
    claim = runs.claim_next("replica-a")
    assert claim is not None and claim.approval_token is not None
    approvals = ApprovalService(database, config, runs)
    return runs, run, claim, approvals


def request_body(call_id: str = "call-1") -> CreateApprovalRequest:
    return CreateApprovalRequest(
        tool="Bash",
        command="curl https://example.com",
        tool_call_id=call_id,
        rationale="inspect public documentation",
        audit_reason="explicit curl",
    )


def test_approval_is_persisted_single_use_and_denial_is_reused(
    database, config, run_spec
) -> None:
    runs, run, claim, approvals = create_claim(database, config, run_spec)
    opened = approvals.request(claim.approval_token, request_body())
    assert opened.status is ApprovalStatus.PENDING
    assert runs.get(run.id).status is RunStatus.WAITING_APPROVAL

    approved = approvals.decide(
        "cyber-agent",
        opened.id,
        ApprovalDecisionRequest(
            approved=True, note="one request only", decided_by="user-1"
        ),
    )
    assert approved.status is ApprovalStatus.APPROVED
    consumed = approvals.consume(claim.approval_token, opened.id)
    assert consumed.status is ApprovalStatus.CONSUMED
    with pytest.raises(DispatcherConflict, match="consumption"):
        approvals.consume(claim.approval_token, opened.id)

    repeated = approvals.request(claim.approval_token, request_body("call-2"))
    assert repeated.id != opened.id
    denied = approvals.decide(
        "cyber-agent",
        repeated.id,
        ApprovalDecisionRequest(approved=False, decided_by="user-1"),
    )
    assert denied.status is ApprovalStatus.DENIED
    denied_again = approvals.request(claim.approval_token, request_body("call-3"))
    assert denied_again.id == repeated.id


def test_same_command_can_expire_repeatedly_within_one_attempt(
    database, config, run_spec
) -> None:
    # The old (run, attempt, fingerprint, status) key made the second expiry of
    # the same command collide on 'expired' and /v1/approvals answer 503.
    _, _, claim, approvals = create_claim(database, config, run_spec)
    expired_ids = []
    for call_id in ("call-1", "call-2"):
        opened = approvals.request(claim.approval_token, request_body(call_id))
        assert opened.status is ApprovalStatus.PENDING
        assert approvals.expire(now=opened.expires_at) == 1
        expired_ids.append(opened.id)
    assert len(set(expired_ids)) == 2
    for approval_id in expired_ids:
        assert approvals.get(claim.approval_token, approval_id).status is (
            ApprovalStatus.EXPIRED
        )


def test_cancelled_run_invalidates_approval_capability(database, config, run_spec) -> None:
    runs, run, claim, approvals = create_claim(database, config, run_spec)
    opened = approvals.request(claim.approval_token, request_body())
    runs.cancel(run.id, "cyber-agent", "project stopped")
    with pytest.raises(Exception, match="no longer active"):
        approvals.get(claim.approval_token, opened.id)
    assert approvals.get_for_client("cyber-agent", opened.id).status is ApprovalStatus.CANCELLED


def test_classifier_fails_closed_without_model_config(config) -> None:
    decision = EgressClassifier(config).classify("Bash", "python3 unknown.py")
    assert decision.external is True


def test_approval_models_respect_client_model_allowlist(database, config, run_spec):
    from agent_dispatcher.llm.registry import RegistryError

    config.clients["cyber-agent"].llm_models = ["model-a"]
    spec = run_spec.model_copy(update={"approval_model_ids": ["model-b"]})
    with pytest.raises(RegistryError, match="execution_profile_not_authorized"):
        RunService(database, config).create(spec, client_id="cyber-agent")
