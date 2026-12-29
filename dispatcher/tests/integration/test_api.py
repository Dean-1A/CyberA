from __future__ import annotations

from fastapi.testclient import TestClient

from agent_dispatcher.api import create_app


def test_run_api_is_client_scoped_and_idempotent(database, config, run_spec) -> None:
    with TestClient(create_app(config, database=database)) as client:
        assert client.get("/health").json() == {"status": "ok"}
        assert client.get("/v1/capabilities").status_code == 401

        headers = {"Authorization": "Bearer client-secret"}
        capabilities = client.get("/v1/capabilities", headers=headers)
        assert capabilities.status_code == 200
        assert capabilities.json()["worker_profiles"] == ["pi-primary"]

        created = client.post(
            "/v1/runs",
            headers=headers,
            json={"spec": run_spec.model_dump(mode="json")},
        )
        assert created.status_code == 201
        run_id = created.json()["id"]
        repeated = client.post(
            "/v1/runs",
            headers=headers,
            json={"spec": run_spec.model_dump(mode="json")},
        )
        assert repeated.status_code == 200
        assert repeated.json()["id"] == run_id

        fetched = client.get(f"/v1/runs/{run_id}", headers=headers)
        assert fetched.status_code == 200
        queried = client.post(
            "/v1/runs/query",
            headers=headers,
            json={"run_ids": [run_id, "missing-run"]},
        )
        assert queried.status_code == 200
        assert [item["id"] for item in queried.json()] == [run_id]
        cancelled = client.post(
            f"/v1/runs/{run_id}/cancel",
            headers=headers,
            json={"reason": "project stopped"},
        )
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "cancelled"


def test_approval_api_separates_run_capability_from_client_token(
    database, config, run_spec
) -> None:
    app = create_app(config, database=database)
    headers = {"Authorization": "Bearer client-secret"}
    with TestClient(app) as client:
        created = client.post(
            "/v1/runs",
            headers=headers,
            json={"spec": run_spec.model_dump(mode="json")},
        )
        assert created.status_code == 201
        claim = app.state.run_service.claim_next("replica-a")
        assert claim is not None and claim.approval_token is not None
        runtime_headers = {
            "Authorization": f"Bearer {claim.approval_token}"
        }
        opened = client.post(
            "/v1/runtime/approvals",
            headers=runtime_headers,
            json={
                "tool": "Bash",
                "command": "curl https://example.com",
                "tool_call_id": "call-1",
                "rationale": "",
                "audit_reason": "explicit curl",
            },
        )
        assert opened.status_code == 200
        approval_id = opened.json()["id"]
        pending = client.get("/v1/approvals", headers=headers)
        assert [item["id"] for item in pending.json()] == [approval_id]
        decided = client.post(
            f"/v1/approvals/{approval_id}/decision",
            headers=headers,
            json={"approved": True, "note": "once", "decided_by": "user-1"},
        )
        assert decided.json()["status"] == "approved"
        consumed = client.post(
            f"/v1/runtime/approvals/{approval_id}/consume",
            headers=runtime_headers,
            json={},
        )
        assert consumed.json()["status"] == "consumed"


def test_step_window_route_returns_tail_and_scoped_event(database, config, run_spec):
    from datetime import UTC, datetime

    from dispatcher_contracts import RunEvent

    with TestClient(create_app(config, database=database)) as client:
        headers = {"Authorization": "Bearer client-secret"}
        spec = run_spec.model_copy(update={"run_id": "proj/g001/execute/i005"})
        service = client.app.state.run_service
        service.create(spec, client_id="cyber-agent")
        owner = service.claim_next("fixture")
        service.append_events(spec.run_id, owner.attempt, owner.token, [
            RunEvent(seq=i,kind="think",content=f"result {i}",recorded_at=datetime.now(UTC))
            for i in range(62)
        ])
        request = {"run_ids":[spec.run_id],"limit":1}
        tail = client.post("/v1/runs/event-window",headers=headers,json=request)
        assert tail.status_code == 200
        event = tail.json()["events"][0]
        assert event["content"] == "result 61"
        detail = client.post("/v1/runs/event-window",headers=headers,json={**request,"event_id":event["id"]})
        assert detail.json()["content"] == event["content"]
        assert client.post("/v1/runs/event-window",json=request).status_code == 401
