import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cyber_agent.api.history import HistoryMiddleware


def row(identity, namespace, project_type="dast"):
    return {
        "id": identity,
        "namespace": namespace,
        "project_type": project_type,
        "public_url": None,
    }


@pytest.fixture
def history_app(monkeypatch):
    projects = {
        "own": row("own", "scanner-test"),
        "other": row("other", "ops"),
        "owned": {**row("owned", "ops"), "public_url": "https://owner.test"},
    }
    served = {"namespace": None, "hits": 0}

    database = SimpleNamespace(namespace="scanner-test")
    monkeypatch.setattr(
        HistoryMiddleware,
        "_database",
        staticmethod(lambda scope: database),
    )
    monkeypatch.setattr(
        HistoryMiddleware,
        "_project_namespace",
        staticmethod(lambda db, project_id: projects.get(project_id)),
    )

    app = FastAPI()
    app.add_middleware(HistoryMiddleware)

    from cyber_agent.persistence.scope import namespace as current_namespace

    @app.get("/api/projects/{project_id}")
    def detail(project_id: str):
        served["hits"] += 1
        served["namespace"] = current_namespace(
            SimpleNamespace(info={"cyber_agent_namespace": "scanner-test"})
        )
        return {"project": {"id": project_id, "title": "x"}}

    @app.get("/api/projects/{project_id}/runs")
    def runs(project_id: str):
        served["hits"] += 1
        served["namespace"] = current_namespace(
            SimpleNamespace(info={"cyber_agent_namespace": "scanner-test"})
        )
        return {"runs": []}

    @app.get("/api/projects/{project_id}/coverage-ledger")
    @app.get("/api/projects/{project_id}/heat")
    def product_view(project_id: str):
        served["hits"] += 1
        served["namespace"] = current_namespace(
            SimpleNamespace(info={"cyber_agent_namespace": "scanner-test"})
        )
        return {"items": []}

    @app.get("/api/projects/{project_id}/sandbox")
    def sandbox(project_id: str):
        served["hits"] += 1
        return {"url": "http://sandbox.test"}

    @app.get("/api/projects/{project_id}/login")
    def login(project_id: str):
        served["hits"] += 1
        return {"sessions": []}

    @app.get("/api/projects/{project_id}/login/{session_id}/screenshot")
    def screenshot(project_id: str, session_id: str):
        served["hits"] += 1
        return {"image": ""}

    @app.post("/api/projects/{project_id}/login/availability")
    def availability(project_id: str):
        served["hits"] += 1
        return {}

    @app.put("/api/projects/{project_id}/title")
    def rename(project_id: str):
        served["hits"] += 1
        return {"renamed": True}

    return TestClient(app), served


def test_own_project_is_served_without_marker(history_app):
    client, served = history_app
    response = client.get("/api/projects/own")
    assert response.status_code == 200
    assert response.json()["project"] == {"id": "own", "title": "x"}
    assert "read_only" not in response.json()["project"]
    assert served["namespace"] == "scanner-test"


def test_foreign_detail_includes_owner_url_when_registered(history_app):
    client, _ = history_app
    body = client.get("/api/projects/owned").json()
    assert body["project"]["read_only"] is True
    assert body["project"]["owner_url"] == "https://owner.test"


def test_foreign_detail_is_read_from_owner_namespace(history_app):
    client, served = history_app
    response = client.get("/api/projects/other")
    assert response.status_code == 200
    body = response.json()
    assert body["project"]["read_only"] is True
    assert body["project"]["namespace"] == "ops"
    assert response.headers["cache-control"] == "no-store"
    # Repository calls inside the request saw the owning namespace.
    assert served["namespace"] == "ops"


def test_foreign_views_run_in_owner_namespace(history_app):
    client, served = history_app
    assert client.get("/api/projects/other/runs").status_code == 200
    assert served["namespace"] == "ops"


@pytest.mark.parametrize("view", ["coverage-ledger", "heat"])
def test_foreign_product_views_are_readable(history_app, view):
    client, served = history_app
    assert client.get(f"/api/projects/other/{view}").status_code == 200
    assert served["namespace"] == "ops"




def test_foreign_login_state_is_readable(history_app):
    client, served = history_app
    assert client.get("/api/projects/other/login").json() == {"sessions": []}
    assert served["hits"] == 1


def test_foreign_mutations_and_interactive_environments_are_blocked(history_app):
    client, served = history_app
    for method, path in (
        ("PUT", "/api/projects/other/title"),
        ("GET", "/api/projects/other/sandbox"),
        ("GET", "/api/projects/other/sandboxes"),
        ("GET", "/api/projects/other/login/s1/screenshot"),
        ("POST", "/api/projects/other/login/availability"),
    ):
        response = client.request(method, path)
        assert response.status_code == 403, path
        assert (
            json.loads(response.content)["detail"] == "history projects are read-only"
        )
    assert served["hits"] == 0


def test_unknown_project_falls_through(history_app):
    client, _ = history_app
    # Unknown ids are the local app's concern (404 with real repositories);
    # the stub route here only proves the middleware did not intercept.
    assert client.get("/api/projects/missing").status_code == 200
