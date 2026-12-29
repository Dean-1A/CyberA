from datetime import timedelta

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import update

from agent_dispatcher.api import create_app
from agent_dispatcher.config import ClientConfig
from agent_dispatcher.persistence import approval_requests, utcnow


def open_request(app, client, run_spec):
    created = client.post("/v1/runs", json={"spec": run_spec.model_dump(mode="json")})
    assert created.status_code == 201, created.text
    claim = app.state.run_service.claim_next("approval-reader-test")
    response = client.post(
        "/v1/runtime/approvals",
        headers={"Authorization": f"Bearer {claim.approval_token}"},
        json={
            "tool": "bash",
            "command": "curl https://example.invalid",
            "tool_call_id": "read-test",
        },
    )
    assert response.status_code == 200
    return response.json()["id"]


def test_client_can_read_resolved_approvals_but_not_another_clients(
    database, config, run_spec
):
    config.clients["other"] = ClientConfig(token=SecretStr("other-client-token"))
    app = create_app(config, database=database)
    with TestClient(app, headers={"Authorization": "Bearer client-secret"}) as client:
        approval_id = open_request(app, client, run_spec)
        path = f"/v1/approvals/{approval_id}"
        assert client.get(path).json()["status"] == "pending"
        assert (
            client.get(
                path, headers={"Authorization": "Bearer other-client-token"}
            ).status_code
            == 404
        )
        assert (
            client.get(path, headers={"Authorization": "Bearer wrong"}).status_code
            == 401
        )
        result = client.post(
            path + "/decision", json={"approved": False, "decided_by": "reviewer"}
        )
        assert result.json()["status"] == "denied"
        assert client.get(path).json()["status"] == "denied"
        assert client.get("/v1/approvals").json() == []


def test_decision_checks_expiry_without_a_prior_poll(database, config, run_spec):
    app = create_app(config, database=database)
    with TestClient(app, headers={"Authorization": "Bearer client-secret"}) as client:
        approval_id = open_request(app, client, run_spec)
        with database.transaction() as conn:
            conn.execute(
                update(approval_requests)
                .where(approval_requests.c.id == approval_id)
                .values(expires_at=utcnow() - timedelta(seconds=1))
            )
        result = client.post(
            f"/v1/approvals/{approval_id}/decision",
            json={"approved": True, "decided_by": "too-late"},
        )
        assert result.json()["status"] == "expired"
        assert client.get(f"/v1/approvals/{approval_id}").json()["status"] == "expired"


def test_history_is_durable_paginated_and_scoped(database, config, run_spec):
    config.clients["other"] = ClientConfig(token=SecretStr("other-client-token"))
    app = create_app(config, database=database)
    path = "/v1/approvals/history"
    body = {"run_ids": [run_spec.run_id]}
    with TestClient(app, headers={"Authorization": "Bearer client-secret"}) as client:
        approval_id = open_request(app, client, run_spec)
        assert client.post(path, json=body).json() == []  # Pending is not history.
        result = client.post(f"/v1/approvals/{approval_id}/decision", json={
            "approved": False, "decided_by": "reviewer", "note": "outside scope",
        })
        assert result.status_code == 200
        history = client.post(path, json=body).json()
        assert len(history) == 1
        assert history[0]["id"] == approval_id
        assert history[0]["status"] == "denied"
        assert history[0]["decided_by"] == "reviewer"
        assert history[0]["note"] == "outside scope"
        assert client.post(path, json={**body, "offset": 1}).json() == []
        assert client.post(path, json={**body, "status": "approved"}).json() == []
        assert client.post(path, json={"run_ids": ["other-project/run"]}).json() == []
        assert client.post(path, json=body, headers={"Authorization": "Bearer other-client-token"}).json() == []
        assert client.post(path, json=body, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.post(path, json={**body, "limit": 102}).status_code == 422
        assert client.post(path, json={"run_ids": []}).status_code == 422
        with database.transaction() as conn:
            conn.execute(update(approval_requests).where(approval_requests.c.id == approval_id).values(status="consumed"))
        assert client.post(path, json={**body, "status": "approved"}).json()[0]["status"] == "consumed"
    # Reads span namespaces sharing the database for the same client (7c0ec81);
    # decisions stay scoped to the owning namespace.
    other_app = create_app(config.model_copy(update={"namespace": "other"}), database=database)
    with TestClient(other_app, headers={"Authorization": "Bearer client-secret", "X-Dispatcher-Namespace": "other"}) as other:
        assert [item["id"] for item in other.post(path, json=body).json()] == [approval_id]
        decision = other.post(
            f"/v1/approvals/{approval_id}/decision",
            json={"approved": True, "decided_by": "other-namespace"},
        )
        assert decision.status_code == 404
