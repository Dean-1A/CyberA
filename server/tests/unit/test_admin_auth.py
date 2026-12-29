import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cyber_agent.api.routes import model_settings


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "admin-secret")
    app = FastAPI()
    app.include_router(model_settings.router)
    return TestClient(app)


@pytest.mark.parametrize(
    "headers,status",
    [
        ({}, 401),
        ({"Authorization": "Bearer wrong"}, 403),
        ({"Authorization": "admin-secret"}, 403),
    ],
)
def test_admin_routes_use_the_shared_admin_check(client, headers, status):
    # Rejected by the shared constant-time check before any service is touched.
    response = client.get("/api/admin/model-settings", headers=headers)
    assert response.status_code == status


def test_unconfigured_admin_token_disables_admin_routes(client, monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_ADMIN_TOKEN")
    response = client.get(
        "/api/admin/model-settings",
        headers={"Authorization": "Bearer "},
    )
    assert response.status_code == 503


def test_retired_verification_routes_are_absent():
    from cyber_agent.app import create_app

    paths = create_app(start_coordinator=False).openapi()["paths"]
    assert not any(
        any(retired in path for retired in (
            "/api/admin/sast-verifications", "/api/admin/poc/tasks",
            "/api/admin/verification-materials", "/candidate-verifications",
        )) for path in paths
    )
    # Neither the SAST Graph routes nor the retired CPG MCP remain.
    assert not any(path.startswith("/internal/sast-graph/") for path in paths)
    assert "/api/projects" in paths
