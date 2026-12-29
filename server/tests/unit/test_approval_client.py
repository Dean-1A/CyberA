import json
from datetime import timedelta

import httpx
import pytest
from dispatcher_contracts import ApprovalDecisionRequest

from cyber_agent.core.runs.client import DispatcherClient, DispatcherServerConfig


@pytest.mark.parametrize("suffix, offset", [("", 0), ("Z", 0), ("+08:00", 8)])
def test_dispatcher_approval_dates_preserve_utc_semantics(suffix, offset):
    body = {
        "id": "approval-test",
        "run_id": "run-test",
        "attempt": 1,
        "tool": "bash",
        "command": "curl https://example.invalid",
        "status": "approved",
        **{
            name: "2026-09-10T01:00:00" + suffix
            for name in ("created_at", "expires_at", "decided_at", "consumed_at")
        },
    }
    config = DispatcherServerConfig(
        base_url="http://dispatcher.test", token="service", callback_token="callback"
    )

    def handle(request):
        return httpx.Response(200, json=[body] if request.method == "GET" else body)

    with httpx.Client(
        base_url=config.base_url, transport=httpx.MockTransport(handle)
    ) as http:
        client = DispatcherClient(config, client=http)
        results = [
            client.pending_approvals()[0],
            client.decide_approval(
                "approval-test",
                ApprovalDecisionRequest(approved=True, decided_by="reviewer"),
            ),
        ]
    for item in results:
        for name in ("created_at", "expires_at", "decided_at", "consumed_at"):
            assert getattr(item, name).utcoffset() == timedelta(hours=offset)
            assert json.loads(item.model_dump_json())[name].endswith(
                "+08:00" if offset else "Z"
            )


@pytest.mark.parametrize("status,expected", [(404, 409), (409, 409), (401, 502), (500, 502)])
def test_approval_decision_never_exposes_upstream_diagnostics(status, expected):
    from unittest.mock import Mock

    from cyber_agent.core.errors import DependencyFailure, StateConflict
    from cyber_agent.core.projects.approvals import submit_decision

    response = httpx.Response(status, text="private upstream credentials", request=httpx.Request("POST", "http://dispatcher.test"))
    client = Mock()
    client.decide_approval.side_effect = httpx.HTTPStatusError("private diagnostics", request=response.request, response=response)
    with pytest.raises(StateConflict if expected == 409 else DependencyFailure) as caught:
        submit_decision(client, "approval", ApprovalDecisionRequest(approved=True, decided_by="reviewer"))
    assert "private" not in str(caught.value)
    assert "credentials" not in str(caught.value)
