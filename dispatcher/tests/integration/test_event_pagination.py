from fastapi.testclient import TestClient
from sqlalchemy import insert

from agent_dispatcher.api import create_app
from agent_dispatcher.persistence.database import utcnow
from agent_dispatcher.persistence.tables import agent_run_events


def test_event_page_limit_and_database_cursor(database, config, run_spec):
    headers = {"Authorization": "Bearer client-secret"}
    with TestClient(create_app(config, database=database)) as client:
        created = client.post(
            "/v1/runs", headers=headers, json={"spec": run_spec.model_dump(mode="json")}
        )
        assert created.status_code == 201
        run_id = created.json()["id"]
        with database.transaction() as conn:
            conn.execute(
                insert(agent_run_events),
                [
                    {
                        "id": 5000 + index,
                        "run_id": run_id,
                        "attempt": 1,
                        "seq": index + 1,
                        "kind": "think",
                        "content": "step",
                        "recorded_at": utcnow(),
                    }
                    for index in range(3)
                ],
            )
        url = f"/v1/runs/{run_id}/events"
        first = client.get(url, headers=headers, params={"limit": 2})
        assert first.status_code == 200
        assert [row["id"] for row in first.json()["events"]] == [5000, 5001]
        tail = client.get(url, headers=headers, params={"since": 5001, "limit": 2})
        assert [row["id"] for row in tail.json()["events"]] == [5002]
        assert len(client.get(url, headers=headers).json()["events"]) == 3
        for limit in (0, 2001):
            assert (
                client.get(url, headers=headers, params={"limit": limit}).status_code
                == 422
            )
