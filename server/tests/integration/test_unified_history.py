from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from cyber_agent.app import create_app
from cyber_agent.core.projects.models import Project, ProjectStatus, ProjectType
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.persistence.database import Database, utc_now
from tests.integration.test_namespace import planes as planes
from tests.support import FakeDispatcher


@pytest.fixture
def readers(planes):
    (ops_db, _, _, ops_client, ops_id), (test_db, _, _, test_client, test_id) = planes
    return (ops_db, ops_client, ops_id), (test_db, test_client, test_id)


def test_shared_list_marks_foreign_projects_read_only(readers):
    (ops_db, ops_client, ops_id), (test_db, test_client, test_id) = readers
    for client, namespace in ((ops_client, ops_db.namespace), (test_client, test_db.namespace)):
        rows = client.get("/api/projects?limit=1000").json()
        assert {r["id"] for r in rows} == {ops_id, test_id}
        assert all(r["read_only"] == (r["namespace"] != namespace) for r in rows)


def test_foreign_detail_is_served_locally_and_marked_read_only(readers):
    (ops_db, ops_client, ops_id), (_, test_client, test_id) = readers
    detail = test_client.get(f"/api/projects/{ops_id}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["project"]["id"] == ops_id
    assert body["project"]["read_only"] is True
    assert body["project"]["namespace"] == ops_db.namespace
    assert detail.headers["cache-control"] == "no-store"
    # The owning environment serves its own project without the marker.
    own = ops_client.get(f"/api/projects/{ops_id}").json()
    assert not own["project"].get("read_only")


def test_foreign_runs_and_new_namespace_read_across_types(planes, core_database):
    (ops_db, _, _, ops_client, ops_id), (test_db, _, _, _, test_id) = planes
    cloud_ns = "cloud_" + uuid4().hex[:12]
    cloud_db = Database(ops_db._engine.url, namespace=cloud_ns)
    cloud_config = DispatcherServerConfig(
        base_url="http://dispatcher.test",
        token="client",
        callback_token="callback",
        namespace=cloud_ns,
    )
    extra_id = "proj_" + uuid4().hex
    with core_database.transaction() as conn:
        insert_project(
            conn,
            Project(
                id=extra_id,
                project_type=ProjectType.DAST,
                title="dast",
                status=ProjectStatus.COMPLETED,
                created_at=utc_now(),
                updated_at=utc_now(),
            ),
        )
    cloud_app = create_app(
        database=cloud_db,
        dispatcher_config=cloud_config,
        dispatcher_client=FakeDispatcher(cloud_db),
        start_coordinator=False,
    )
    try:
        with TestClient(cloud_app) as cloud_client:
            rows = cloud_client.get("/api/projects?limit=1000").json()
            assert {r["id"] for r in rows} == {ops_id, test_id, extra_id}
            assert {r["project_type"] for r in rows} == {"dast"}
            assert all(r["read_only"] for r in rows)
            response = cloud_client.get(f"/api/projects/{ops_id}/runs")
            assert response.status_code == 200 and "runs" in response.json()
            for method, suffix in (
                ("PUT", "/title"),
                ("POST", "/retry"),
                ("DELETE", ""),
                ("GET", "/sandbox"),
                ("GET", "/sandboxes"),
            ):
                assert (
                    cloud_client.request(
                        method, f"/api/projects/{ops_id}{suffix}"
                    ).status_code
                    == 403
                )
    finally:
        with core_database.transaction() as conn:
            from cyber_agent.persistence import tables as t

            for table in reversed(list(t.metadata.tables.values())):
                if "project_id" in table.c:
                    conn.execute(delete(table).where(table.c.project_id == extra_id))
            conn.execute(delete(t.projects).where(t.projects.c.id == extra_id))
        cloud_db.dispose()
