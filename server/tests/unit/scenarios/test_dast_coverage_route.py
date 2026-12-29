"""Coverage HTTP endpoint gating (design §5/§9, M4b)."""

from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert

from cyber_agent.api.dependencies import services
from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import routes as asset_routes


@contextmanager
def _nullcontext(value):
    yield value


DAST_ID = "proj_" + "a" * 32


@pytest.fixture
def client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.projects,
        t.investigation_projects,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_asset_relations,
        t.investigation_intent_assets,
        t.investigation_fact_assets,
        t.investigation_facts,
        t.investigation_finding_assets,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    monkeypatch.setattr(
        repo, "scope", lambda conn, pid, **kw: (SimpleNamespace(), {})
    )
    # sqlite memory DBs are per-connection: share one persistent connection
    # with the app (the ledger-route test pattern).
    store = engine.connect()
    from datetime import UTC, datetime

    now = datetime.now(UTC)
    store.execute(
        insert(t.projects).values(
            id=DAST_ID,
            namespace="default",
            project_type="dast",
            title="DAST",
            status="active",
            execution_seconds=0,
            created_at=now,
            updated_at=now,
        )
    )
    store.execute(
        insert(t.investigation_projects).values(
            project_id=DAST_ID, asset_revision=1
        )
    )
    store.commit()

    app = FastAPI()
    from cyber_agent.api.errors import install_errors

    install_errors(app)
    app.include_router(asset_routes.router)
    database = SimpleNamespace(
        connection=lambda: _nullcontext(store), transaction=engine.begin
    )
    app.dependency_overrides[services] = lambda: SimpleNamespace(database=database)
    return TestClient(app)


def test_coverage_endpoint_serves_dast_and_rejects_plain_inventory(client, monkeypatch):
    response = client.get(f"/api/projects/{DAST_ID}/assets/coverage")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 0 and body["tested"] == 0
    assert "untested_top" in body and "note" in body
    # DAST adds risk-coverage counts to the same summary.
    assert body["risk_coverage"]["entries"] == 0 and body["risk_coverage"]["pk_max"] == 0

    ledger = f"/api/projects/{DAST_ID}/coverage-ledger/assets"
    assert client.get(ledger, params={"risk": "gaps"}).json()["items"] == []
    assert client.get(ledger, params={"risk": "other"}).status_code == 422

    # No scene declares asset_inventory without asset_intel now;
    # strip asset_intel to keep the gate covered.
    monkeypatch.setitem(CAPABILITIES, ProjectType.DAST, tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c != "asset_intel"))
    denied = client.get(f"/api/projects/{DAST_ID}/assets/coverage")
    assert denied.status_code == 409
    assert "asset_intel" in denied.json()["error"]["message"]
