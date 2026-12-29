"""DAST egress pacing: a project setting the server publishes to the gateway."""

import json
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import (
    JSON,
    Column,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    insert,
    select,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.api.dependencies import services
from cyber_agent.api.errors import install_errors
from cyber_agent.core.projects.models import (
    CAPABILITIES,
    ProjectCapabilityUnavailable,
    ProjectType,
)
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import pacing
from cyber_agent.scenarios.investigation import routes as project_routes
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject


@pytest.fixture
def engine():
    # StaticPool: the route's thread and the test share one in-memory database.
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    metadata = MetaData()
    table = Table(
        t.investigation_projects.name, metadata,
        Column("project_id", String, primary_key=True),
        Column("decide_quiet_mode", Integer),
        Column("egress_pacing", String),
        Column("operator_attended", Integer),
        Column("egress_headers_json", JSON),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(insert(table), [
            {"project_id": "p1", "decide_quiet_mode": 1, "egress_pacing": "off",
             "operator_attended": 0, "egress_headers_json": None},
            {"project_id": "p2", "decide_quiet_mode": 1, "egress_pacing": "balanced",
             "operator_attended": 0, "egress_headers_json": None},
        ])
    engine.table = table
    yield engine
    engine.dispose()


class FakeProject(SimpleNamespace):
    @property
    def capabilities(self):
        return CAPABILITIES[self.project_type]

    def require_capability(self, capability):
        if capability not in self.capabilities:
            raise ProjectCapabilityUnavailable(f"project has no {capability} capability")


def client(engine, project_type=ProjectType.DAST):
    @contextmanager
    def mutation(project_id, *, project_type=None, capability=None):
        with engine.begin() as conn:
            yield conn, FakeProject(id=project_id, project_type=kind)

    kind = project_type
    app = FastAPI()
    install_errors(app)
    app.include_router(project_routes.router)
    app.dependency_overrides[services] = lambda: SimpleNamespace(
        projects=SimpleNamespace(mutation=mutation),
        database=SimpleNamespace(connection=engine.connect),
    )
    return TestClient(app)


def test_a_rolled_back_change_never_reaches_the_gateway(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))

    @contextmanager
    def failing_mutation(project_id, *, project_type=None, capability=None):
        with engine.begin() as conn:
            yield conn, FakeProject(id=project_id, project_type=ProjectType.DAST)
            raise RuntimeError("commit failed")

    container = SimpleNamespace(
        projects=SimpleNamespace(mutation=failing_mutation),
        database=SimpleNamespace(connection=engine.connect),
    )
    body = project_routes.settings.ProjectSettingsUpdate(egress_pacing="quiet")
    with pytest.raises(RuntimeError):
        project_routes.put_project_settings("p1", body, container)
    assert not (tmp_path / "_noise.json").exists()


def test_new_projects_default_to_full_speed():
    body = {"project_type": "dast", "entry_url": "https://target.example/"}
    assert CreateDastProject.model_validate(body).egress_pacing == "off"
    assert CreateDastProject.model_validate({**body, "egress_pacing": "quiet"}).egress_pacing == "quiet"
    with pytest.raises(ValueError):
        CreateDastProject.model_validate({**body, "egress_pacing": "aggressive"})


def test_settings_route_updates_pacing_and_publishes_the_gateway_map(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    api = client(engine)
    response = api.put("/api/projects/p1/settings", json={"egress_pacing": "quiet"})
    assert response.status_code == 200
    assert response.json() == {
        "decide_quiet_mode": True,
        "egress_pacing": "quiet",
        "egress_headers": {
            "ua_mode": "default",
            "user_agent": None,
            "headers": {},
            "hosts": [],
        },
        "operator_attended": False,
    }
    published = json.loads((tmp_path / "_noise.json").read_text())
    assert published == {"project_pacing": {"p1": "quiet", "p2": "balanced"}}
    with engine.connect() as conn:  # the other setting is untouched
        assert conn.execute(
            select(engine.table.c.decide_quiet_mode).where(engine.table.c.project_id == "p1")
        ).scalar_one() == 1

    api.put("/api/projects/p2/settings", json={"egress_pacing": "off", "decide_quiet_mode": False})
    published = json.loads((tmp_path / "_noise.json").read_text())
    assert published == {"project_pacing": {"p1": "quiet"}}
    assert not list(tmp_path.glob(".*.tmp"))


def test_settings_route_rejects_unknown_or_empty_settings(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    api = client(engine)
    assert api.put("/api/projects/p1/settings", json={"egress_pacing": "fast"}).status_code == 422
    assert api.put("/api/projects/p1/settings", json={}).status_code == 422
    # Quiet Mode alone does not rewrite the gateway map.
    assert api.put("/api/projects/p1/settings", json={"decide_quiet_mode": False}).status_code == 200
    assert not (tmp_path / "_noise.json").exists()


def test_settings_follow_capabilities_not_project_type(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    # A project type with quiet_decide but no recorded_egress: pacing is
    # refused, not ignored, and the gateway map stays untouched.
    monkeypatch.setitem(CAPABILITIES, ProjectType.DAST, tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c != "recorded_egress"))
    api = client(engine, ProjectType.DAST)
    assert api.put("/api/projects/p1/settings", json={"egress_pacing": "quiet"}).status_code == 409
    assert api.put("/api/projects/p1/settings", json={"decide_quiet_mode": False}).status_code == 200
    assert not (tmp_path / "_noise.json").exists()


def test_publish_without_a_traffic_dir_is_a_no_op(engine, monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_TRAFFIC_DIR", raising=False)
    with engine.begin() as conn:
        assert pacing.publish(conn) is None
    pacing.republish(SimpleNamespace(connection=None))  # never touches the DB


def test_startup_publish_survives_a_broken_database(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))

    @contextmanager
    def broken():
        raise RuntimeError("database down")
        yield

    pacing.republish(SimpleNamespace(connection=broken))
    assert not (tmp_path / "_noise.json").exists()


def test_gateway_reads_what_the_server_writes(engine, tmp_path, monkeypatch):
    """The server's file is exactly what the gateway addon parses."""
    import importlib.util
    import sys
    from pathlib import Path

    gateway = Path(__file__).resolve().parents[4] / "deploy/images/egress-gateway"
    sys.path.insert(0, str(gateway))
    try:
        spec = importlib.util.spec_from_file_location("noise_governor_ut", gateway / "noise_governor.py")
        governor = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(governor)
    finally:
        sys.path.remove(str(gateway))
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    with engine.begin() as conn:
        pacing.publish(conn)
    assert governor.parse_noise_file(tmp_path / "_noise.json") == {"p2": "balanced"}
