from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from cyber_agent.core.errors import DependencyFailure
from cyber_agent.core.projects import approvals
from cyber_agent.core.runs.client import DispatcherClient, DispatcherServerConfig


def test_history_uses_only_project_runs_and_lookahead(monkeypatch):
    monkeypatch.setattr(approvals, "_project_approval_runs", lambda *args: {"run-1"})
    client = Mock()
    client.approval_history.return_value = [
        {"run_id": "run-1", "id": str(i)} for i in range(3)
    ]
    container = SimpleNamespace(coordinator=SimpleNamespace(client=client))
    data = approvals.project_approval_history(
        container, "project", limit=2, offset=20, status="denied"
    )
    assert len(data["items"]) == 2 and data["has_more"]
    client.approval_history.assert_called_once_with(
        ["run-1"], status="denied", offset=20, limit=3
    )
    client.approval_history.return_value = [{"run_id": "foreign"}]
    with pytest.raises(DependencyFailure, match="outside this project"):
        approvals.project_approval_history(container, "project")


def test_history_without_runs_does_not_call_dispatcher(monkeypatch):
    monkeypatch.setattr(approvals, "_project_approval_runs", lambda *args: set())
    assert approvals.project_approval_history(None, "project") == {
        "items": [],
        "has_more": False,
    }


def test_history_client_preserves_actor_and_normalizes_times():
    def handle(request):
        assert request.method == "POST" and request.url.path == "/v1/approvals/history"
        return httpx.Response(
            200,
            json=[
                {
                    "id": "approval-1",
                    "run_id": "run-1",
                    "attempt": 1,
                    "tool": "bash",
                    "command": "curl https://example.invalid",
                    "status": "denied",
                    "created_at": "2026-09-15T00:00:00",
                    "expires_at": "2026-09-15T00:10:00",
                    "decided_at": "2026-09-15T00:00:10",
                    "decided_by": "reviewer",
                    "note": "denied by user",
                }
            ],
        )

    with httpx.Client(
        base_url="http://dispatcher.test", transport=httpx.MockTransport(handle)
    ) as transport:
        client = DispatcherClient(
            DispatcherServerConfig(
                base_url="http://dispatcher.test", token="test", callback_token="test"
            ),
            client=transport,
        )
        item = client.approval_history(["run-1"])[0]
    assert item["decided_by"] == "reviewer"
    assert item["created_at"].tzinfo is not None
    assert item["note"] == "denied by user"
