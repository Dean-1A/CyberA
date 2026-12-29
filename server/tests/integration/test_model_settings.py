import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from sqlalchemy import delete, insert, select, update

from cyber_agent.core.model_settings import (
    ModelSettingsStore,
    SettingsChange,
    SettingsError,
)
from cyber_agent.core.runs.model_admin import ModelAdminClient
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_read_endpoints
from tests.model_settings_support import directory_example, preserve_shared_settings

ADMIN = {"Authorization": "Bearer dummy-server-admin"}


@pytest.mark.parametrize("configured", [False, True])
def test_shared_settings_are_restored_after_failure(core_database, configured):
    store = ModelSettingsStore(core_database)
    if configured:
        store.apply(
            SettingsChange(expected_version=store.get().version), directory_example()
        )
    before = store.get()
    with core_database.transaction() as conn:
        conn.execute(
            insert(project_read_endpoints).values(
                namespace="fixture-baseline",
                public_url="http://before.test",
                updated_at=utc_now(),
            )
        )
    with core_database.connection() as conn:
        endpoints = list(conn.execute(select(project_read_endpoints)).mappings())

    with pytest.raises(RuntimeError, match="test failed"):
        with preserve_shared_settings(core_database):
            store.apply(
                SettingsChange(
                    expected_version=before.version,
                    admission={"max_active_runs": 1},
                    agent_runtime={"min_reason_interval_seconds": 99},
                ),
                directory_example(),
            )
            with core_database.transaction() as conn:
                conn.execute(
                    update(project_read_endpoints).values(
                        public_url="http://changed.test"
                    )
                )
                conn.execute(
                    insert(project_read_endpoints).values(
                        namespace="fixture-added",
                        public_url="http://added.test",
                        updated_at=utc_now(),
                    )
                )
            raise RuntimeError("test failed")

    assert store.get() == before
    with core_database.connection() as conn:
        assert (
            list(conn.execute(select(project_read_endpoints)).mappings()) == endpoints
        )
    with core_database.transaction() as conn:
        conn.execute(
            delete(project_read_endpoints).where(
                project_read_endpoints.c.namespace == "fixture-baseline"
            )
        )


def test_admin_settings_apply_and_no_secret_echo(investigation_app, monkeypatch):
    rig = investigation_app
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "dummy-server-admin")
    assert rig.client.get("/api/admin/model-settings").status_code == 401
    assert (
        rig.client.get(
            "/api/admin/model-settings", headers={"Authorization": "Bearer callback"}
        ).status_code
        == 403
    )
    current = rig.client.get("/api/admin/model-settings", headers=ADMIN)
    assert current.headers["cache-control"] == "no-store"
    value = current.json()
    change = {k: value[k] for k in ("stage_routes", "admission")}
    change["expected_version"] = value["version"]
    other_routes = {
        name: dict(routes)
        for name, routes in value["stage_routes"].items()
        if name != "dast"
    }
    change["stage_routes"]["dast"]["reason"] = "model-explore"
    change["admission"]["scenarios"] = {
        "dast": {
            "max_active_runs": "auto",
            "max_running_projects": 4,
            "project_run_limit": 3,
        },
    }
    applied = rig.client.post(
        "/api/admin/model-settings/apply", headers=ADMIN, json=change
    )
    assert applied.status_code == 200, applied.text
    assert applied.json()["stage_routes"]["dast"]["reason"] == ["model-explore"]
    for name, routes in other_routes.items():
        assert applied.json()["stage_routes"][name] == routes
    assert (
        rig.client.get("/api/admin/model-settings", headers=ADMIN).json()["admission"][
            "scenarios"
        ]
        == change["admission"]["scenarios"]
    )
    assert (
        rig.client.post(
            "/api/admin/model-settings/apply", headers=ADMIN, json=change
        ).status_code
        == 409
    )
    bad = rig.client.post(
        "/api/admin/llm/preview",
        headers=ADMIN,
        json={"api_key": "never-echo-this-secret"},
    )
    assert bad.status_code == 422
    assert "never-echo" not in bad.text


def test_delete_model_checks_stage_references(investigation_app, monkeypatch):
    rig = investigation_app
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "dummy-server-admin")
    from unittest.mock import Mock

    admin = Mock()
    admin.request.return_value = {"version": 2}
    rig.app.state.services.model_admin = admin
    routes = rig.app.state.services.model_settings.get().stage_routes
    referenced = next(
        model
        for stages in routes.values()
        for pool in stages.values()
        for model in pool
    )
    for operation in ("preview", "apply"):
        response = rig.client.post(
            f"/api/admin/llm/{operation}",
            headers=ADMIN,
            json={"expected_version": 1, "delete_models": [referenced]},
        )
        assert response.status_code == 409
        assert "请先移除阶段配置" in response.text
    admin.request.assert_not_called()
    response = rig.client.post(
        "/api/admin/llm/apply",
        headers=ADMIN,
        json={"expected_version": 1, "delete_models": ["unused-model"]},
    )
    assert response.status_code == 200
    assert admin.request.call_args.kwargs["change"].delete_models == ["unused-model"]


def test_concurrent_settings_writes_have_one_winner(core_database):
    store = ModelSettingsStore(core_database)
    request = SettingsChange(expected_version=store.get().version)

    def save():
        try:
            store.apply(request, directory_example())
            return 200
        except SettingsError as error:
            return error.status

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: save(), range(2))) == [200, 409]


def test_proxy_sends_key_only_to_fixed_admin_endpoint(investigation_app, monkeypatch):
    rig = investigation_app
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "dummy-server-admin")
    requests = []

    def handler(request):
        requests.append(request)
        assert request.url.path == "/v1/admin/llm/preview"
        assert request.headers["authorization"] == "Bearer dummy-dispatcher-admin"
        assert (
            json.loads(request.content)["keys"][0]["api_key"] == "dummy-secret-to-store"
        )
        return httpx.Response(
            200, json={"version": 0, "applicable": True, "changes": [], "blockers": []}
        )

    with httpx.Client(
        base_url="http://dispatcher.test",
        transport=httpx.MockTransport(handler),
        headers={"Authorization": "Bearer dummy-dispatcher-admin"},
    ) as upstream:
        rig.app.state.services.model_admin = ModelAdminClient("", "", client=upstream)
        result = rig.client.post(
            "/api/admin/llm/preview",
            headers=ADMIN,
            json={
                "expected_version": 0,
                "keys": [
                    {
                        "key_id": "A",
                        "display_name": "A",
                        "base_url": "https://gateway.test/v1",
                        "concurrency_limit": 2,
                        "api_key": "dummy-secret-to-store",
                    }
                ],
            },
        )
        assert result.status_code == 200
        assert "dummy-secret" not in result.text
        assert len(requests) == 1
        assert (
            rig.client.get("/api/admin/llm/unknown", headers=ADMIN).status_code == 422
        )
        assert len(requests) == 1
