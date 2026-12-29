"""Per-project DAST custom User-Agent and request headers: validation, API, and gateway publish."""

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
from cyber_agent.scenarios.investigation import request_headers
from cyber_agent.scenarios.investigation import routes as project_routes
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject


@pytest.fixture
def engine():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    metadata = MetaData()
    table = Table(
        t.investigation_projects.name,
        metadata,
        Column("project_id", String, primary_key=True),
        Column("decide_quiet_mode", Integer),
        Column("egress_pacing", String),
        Column("operator_attended", Integer),
        Column("egress_headers_json", JSON),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            insert(table),
            [
                {
                    "project_id": "p1",
                    "decide_quiet_mode": 0,
                    "egress_pacing": "off",
                    "operator_attended": 0,
                    "egress_headers_json": None,
                },
                {
                    "project_id": "p2",
                    "decide_quiet_mode": 0,
                    "egress_pacing": "off",
                    "operator_attended": 0,
                    "egress_headers_json": {
                        "ua_mode": "append",
                        "user_agent": "bugcrowd-alpha",
                        "headers": {"X-Bug-Bounty": "alpha"},
                        "hosts": ["*.alpha.test"],
                    },
                },
            ],
        )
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


def test_create_dast_project_accepts_and_normalizes_egress_headers():
    body = {
        "project_type": "dast",
        "entry_url": "https://api.example.test/mcp",
        "egress_headers": {
            "ua_mode": "append",
            "user_agent": "  researcher-handle  ",
            "headers": {"X-Bug-Bounty": " researcher "},
            "hosts": ["API.EXAMPLE.TEST.", "*.Example.Test", "api.example.test"],
        },
    }
    parsed = CreateDastProject.model_validate(body)
    assert parsed.egress_headers is not None
    assert parsed.egress_headers.model_dump(mode="json") == {
        "ua_mode": "append",
        "user_agent": "researcher-handle",
        "headers": {"X-Bug-Bounty": "researcher"},
        "hosts": ["api.example.test", "*.example.test"],
    }


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"ua_mode": "append"},  # missing user_agent
        {"ua_mode": "replace", "user_agent": "   "},
        {"ua_mode": "default", "user_agent": "should-not-be-set"},
        {"ua_mode": "append", "user_agent": "line1\r\nline2"},
        {"ua_mode": "default", "headers": {"Cookie": "a=b"}},
        {"ua_mode": "default", "headers": {"Authorization": "Bearer x"}},
        {"ua_mode": "default", "headers": {"User-Agent": "custom"}},
        {"ua_mode": "default", "headers": {"X-CyberAgent-Identity": "grant"}},
        {"ua_mode": "default", "headers": {"Host": "evil.test"}},
        {"ua_mode": "default", "headers": {"Bad Name": "value"}},
        {"ua_mode": "default", "headers": {"X-Test": "line1\nline2"}},
        {"ua_mode": "default", "headers": {"X-Dup": "a", "x-dup": "b"}},
        {"ua_mode": "default", "hosts": ["*.com"]},
        {"ua_mode": "default", "hosts": ["a.*.example.com"]},
        {"ua_mode": "default", "hosts": ["https://example.com"]},
    ],
)
def test_egress_headers_validation_rejects_unsafe_or_malformed_inputs(bad_cfg):
    with pytest.raises(ValueError):
        request_headers.EgressHeadersConfig.model_validate(bad_cfg)


def test_settings_route_updates_headers_and_publishes_gateway_map(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    api = client(engine)

    resp = api.put(
        "/api/projects/p1/settings",
        json={
            "egress_headers": {
                "ua_mode": "append",
                "user_agent": "researcher-handle",
                "headers": {"X-Bug-Bounty": "researcher"},
                "hosts": ["api.example.test", "*.example.test"],
            }
        },
    )
    assert resp.status_code == 200
    assert resp.json()["egress_headers"] == {
        "ua_mode": "append",
        "user_agent": "researcher-handle",
        "headers": {"X-Bug-Bounty": "researcher"},
        "hosts": ["api.example.test", "*.example.test"],
    }
    published = json.loads((tmp_path / "_project_headers.json").read_text())
    assert published == {
        "projects": {
            "p1": {
                "ua_mode": "append",
                "user_agent": "researcher-handle",
                "headers": {"X-Bug-Bounty": "researcher"},
                "hosts": ["api.example.test", "*.example.test"],
            },
            "p2": {
                "ua_mode": "append",
                "user_agent": "bugcrowd-alpha",
                "headers": {"X-Bug-Bounty": "alpha"},
                "hosts": ["*.alpha.test"],
            },
        }
    }

    # Resetting p2 back to default clears its DB column to NULL and drops it from the map.
    clear_resp = api.put(
        "/api/projects/p2/settings",
        json={"egress_headers": {"ua_mode": "default", "headers": {}, "hosts": []}},
    )
    assert clear_resp.status_code == 200
    with engine.connect() as conn:
        assert conn.execute(
            select(engine.table.c.egress_headers_json).where(engine.table.c.project_id == "p2")
        ).scalar_one() is None
    published = json.loads((tmp_path / "_project_headers.json").read_text())
    assert list(published["projects"]) == ["p1"]
    assert not list(tmp_path.glob(".*.tmp"))


def test_project_without_recorded_egress_refuses_egress_headers(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    monkeypatch.setitem(CAPABILITIES, ProjectType.DAST, tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c != "recorded_egress"))
    api = client(engine, ProjectType.DAST)
    resp = api.put(
        "/api/projects/p1/settings",
        json={"egress_headers": {"ua_mode": "append", "user_agent": "bugcrowd"}},
    )
    assert resp.status_code == 409
    assert not (tmp_path / "_project_headers.json").exists()



def test_schema_has_egress_headers_json_column():
    assert "egress_headers_json" in t.investigation_projects.c
