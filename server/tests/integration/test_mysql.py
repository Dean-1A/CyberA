"""MySQL-only investigation invariants replacing the retired SQLite migration tests."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from sqlalchemy import select

from cyber_agent.core.projects.models import ProjectNotFound
from cyber_agent.core.projects.repository import get_project
from cyber_agent.persistence.tables import (
    investigation_intent_edges,
    investigation_projects,
)
from cyber_agent.scenarios.investigation import repository as repo


def test_parallel_fact_ids_use_project_row_locks(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]

    def create(index):
        with rig.db.transaction() as conn:
            return repo.create_fact(conn, project_id, {"claim": f"fact-{index}"})["id"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        ids = list(pool.map(create, range(12)))
    assert set(ids) == {f"f{i:03d}" for i in range(1, 13)}
    with rig.db.connection() as conn:
        assert (
            conn.execute(
                select(investigation_projects.c.next_fact_no).where(
                    investigation_projects.c.project_id == project_id
                )
            ).scalar_one()
            == 13
        )
        with pytest.raises(ProjectNotFound):
            get_project(conn, project_id.upper())


def test_intent_sources_and_products_share_one_typed_edge_table(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    base = f"/api/projects/{project_id}"
    created = rig.client.post(
        base + "/intents",
        json={
            "from_facts": ["origin"],
            "description": "inspect",
            "creator": "user",
            "worker": "user",
        },
    )
    assert created.status_code == 201
    concluded = rig.client.post(
        base + "/intents/i001/conclude",
        json={"worker": "user", "fact": {"claim": "confirmed"}},
    )
    assert concluded.status_code == 200
    with rig.db.connection() as conn:
        rows = conn.execute(
            select(
                investigation_intent_edges.c.edge_role,
                investigation_intent_edges.c.fact_id,
            )
            .where(investigation_intent_edges.c.project_id == project_id)
            .order_by(investigation_intent_edges.c.pk_id)
        ).all()
    assert rows == [("source", "origin"), ("product", "f001")]


def test_application_has_no_sqlite_or_legacy_dispatcher_paths():
    # The DAST traffic reader opens the recording gateway's per-project SQLite
    # stores; it is not application persistence.
    traffic_reader = Path("cyber_agent/scenarios/investigation/traffic.py")
    source = "\n".join(
        path.read_text()
        for path in Path("cyber_agent").rglob("*.py")
        if path != traffic_reader
    )
    assert "import sqlite3" not in source
    assert "mysql_compat" not in source
    assert "from cyber_agent.graph" not in source
    assert "BEGIN IMMEDIATE" not in source
    assert not Path("cyber_agent/persistence/migrate.py").exists()
    assert not Path("cyber_agent/dispatcher/callbacks.py").exists()
