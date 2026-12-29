"""MySQL-backed ownership tests; never use the application database DSN."""

from contextlib import ExitStack
from uuid import uuid4

import pytest
from dispatcher_contracts import ResultCallback, ResultSubmission, canonical_sha256
from fastapi.testclient import TestClient
from sqlalchemy import delete

from cyber_agent.app import create_app
from cyber_agent.core.projects.models import ProjectNotFound
from cyber_agent.core.projects.repository import get_project, list_projects
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.runs.repository import RunNotFound, get_run, list_runs
from cyber_agent.persistence import tables
from cyber_agent.persistence.database import Database
from tests.model_settings_support import configure_models
from tests.support import FakeDispatcher


@pytest.fixture
def planes(core_database, monkeypatch):
    configure_models(core_database)
    prefix = "ns_" + uuid4().hex[:10]
    result, ids = [], []
    with ExitStack() as stack:
        for name in ("ops", "test"):
            db = Database(core_database._engine.url, namespace=f"{prefix}_{name}")
            stack.callback(db.dispose)
            dispatcher = FakeDispatcher(db)
            cfg = DispatcherServerConfig(
                base_url="http://dispatcher.test",
                token="client",
                callback_token="callback",
                namespace=db.namespace,
                runtime_kind="docker", runtime_profile="dast-local",
            )
            monkeypatch.setenv("CYBER_AGENT_PUBLIC_URL", f"http://{name}.test")
            app = create_app(
                database=db,
                dispatcher_config=cfg,
                dispatcher_client=dispatcher,
                start_coordinator=False,
            )
            client = stack.enter_context(TestClient(app))
            response = client.post(
                "/api/projects",
                json={
                    "project_type": "dast",
                    "title": name,
                    "entry_url": "https://target.test/",
                },
            )
            assert response.status_code == 201, response.text
            project_id = response.json()["project"]["id"]
            ids.append(project_id)
            result.append(
                (db, app.state.services.coordinator, dispatcher, client, project_id)
            )
        try:
            yield result
        finally:
            with core_database.transaction() as conn:
                for table in reversed(list(tables.metadata.tables.values())):
                    if "project_id" in table.c:
                        conn.execute(delete(table).where(table.c.project_id.in_(ids)))
                conn.execute(
                    delete(tables.projects).where(tables.projects.c.id.in_(ids))
                )
                conn.execute(
                    delete(tables.project_read_endpoints).where(
                        tables.project_read_endpoints.c.namespace.in_(
                            [r[0].namespace for r in result]
                        )
                    )
                )


def test_api_shares_project_list_but_background_ownership_stays_local(planes):
    (
        (db, ops, dispatch, client, own),
        (other_db, test, other_dispatch, other_client, foreign),
    ) = planes
    visible = {p["id"]: p for p in client.get("/api/projects").json()}
    assert set(visible) == {own, foreign}
    assert visible[own]["read_only"] is False
    assert visible[foreign]["read_only"] is True
    for method, path, body in (
        ("PUT", f"/api/projects/{foreign}/status", {"status": "paused"}),
        ("DELETE", f"/api/projects/{foreign}", None),
    ):
        assert client.request(method, path, json=body).status_code == 403
    with db.connection() as conn:
        assert [p.id for p in list_projects(conn)] == [own]
        with pytest.raises(ProjectNotFound):
            get_project(conn, foreign)
    ops.tick()
    assert dispatch.specs and all(
        s["correlation"]["project_id"] == own for s in dispatch.specs
    )
    assert not other_dispatch.specs
    test.tick()
    assert all(s["correlation"]["project_id"] == foreign for s in other_dispatch.specs)
    with db.connection() as conn:
        run = list_runs(conn)[0]
    with other_db.connection() as conn:
        with pytest.raises(RunNotFound):
            get_run(conn, run.run_id)


def test_callback_namespace_and_result_recovery_do_not_cross(planes):
    (db, ops, dispatch, client, own), (other_db, test, _, other_client, _) = planes
    ops.tick()
    with db.connection() as conn:
        run = list_runs(conn)[0]
    result = ResultSubmission(
        tool_name="finish_decide", arguments={"summary": "test done"}
    )
    payload = ResultCallback(
        delivery_id="delivery",
        run_id=run.run_id,
        correlation=run.spec.correlation,
        attempt=1,
        submission_id="submission",
        payload_sha256=canonical_sha256(result),
        result=result,
    ).model_dump(mode="json")
    assert (
        client.post(
            "/internal/dispatcher/result",
            json=payload,
            headers={
                "Authorization": "Bearer callback",
                "X-Dispatcher-Namespace": other_db.namespace,
            },
        ).status_code
        == 409
    )
    assert (
        other_client.post(
            "/internal/dispatcher/result",
            json=payload,
            headers={
                "Authorization": "Bearer callback",
                "X-Dispatcher-Namespace": other_db.namespace,
            },
        ).status_code
        == 404
    )
    with pytest.raises(RunNotFound):
        test.results.recover_run(run.run_id)
    response = client.post(
        "/internal/dispatcher/result",
        json=payload,
        headers={
            "Authorization": "Bearer callback",
            "X-Dispatcher-Namespace": db.namespace,
        },
    )
    assert response.status_code == 200 and response.json()["accepted"], response.text
    with db.connection() as conn:
        assert get_run(conn, run.run_id).status == "succeeded"
