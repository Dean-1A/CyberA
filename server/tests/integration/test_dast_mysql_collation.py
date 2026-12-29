"""A freshly initialised MySQL 5.7 schema reconciles a DAST project.

The schema is deliberate about collations: identifier columns are ascii_bin while
the database default is utf8mb4_bin. A query that compares a value derived from a
JSON column or a function (utf8mb4_bin) with such an identifier column raises
1267 "Illegal mix of collations", which the coordinator swallows as a deferred
reconcile: the project stays active and no Run is ever created. The fixture applies
the committed schema to an empty database (CYBER_AGENT_SCHEMA_TEST_DATABASE_URL), so
this runs against exactly what a new deployment gets.
"""

from types import SimpleNamespace
from uuid import uuid4

import pytest
from dispatcher_contracts import Capabilities
from fastapi.testclient import TestClient
from sqlalchemy import delete, insert, text

from cyber_agent.app import create_app
from cyber_agent.core.model_settings import ModelSettingsStore, SettingsChange
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence import tables
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation.assets.coverage import OBS, valid_exclusions
from cyber_agent.scenarios.investigation.assets.models import EXCLUSION_REASONS
from tests.model_settings_support import (
    MODEL_LIMITS,
    bounds,
    capacity_example,
    directory_example,
)
from tests.support import FakeDispatcher

PROFILE = "dast-project-browser"
WORKER = "pi-browser"


class DastDispatcher(FakeDispatcher):
    """Reports the project browser service runtime on the browser worker."""

    def capabilities(self):
        self.no_transaction()
        return Capabilities(
            service_version="0.1.0", runtime_profiles=[PROFILE],
            worker_profiles=[WORKER], approval_profiles=[], approval_worker_profiles=[],
            agent_budget_worker_profiles=[WORKER], live_tools_worker_profiles=[WORKER],
            browser_service_runtime_profiles=[PROFILE],
        )

    def get_llm_capacity(self):
        self.no_transaction()
        capacity = capacity_example()
        browser = [
            dict(**bounds(limit), worker_profile=WORKER, runtime_kind="docker", runtime_profile=PROFILE,
                 llm_model_id=model, api="openai-responses")
            for model, limit in MODEL_LIMITS.items()
        ]
        data = capacity.model_dump()
        return type(capacity)(**{**data, "profiles": [*data["profiles"], *browser]})


@pytest.fixture
def dast_rig(core_database, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE", PROFILE)
    store = ModelSettingsStore(core_database)
    store.apply(
        SettingsChange(
            expected_version=store.get().version,
            stage_routes={"dast": {stage: "model-" + stage for stage in ("reason", "explore")}},
        ),
        directory_example(),
    )
    dispatcher = DastDispatcher(core_database)
    config = DispatcherServerConfig(base_url="http://dispatcher.test", token="client", callback_token="callback")
    app = create_app(database=core_database, dispatcher_config=config, dispatcher_client=dispatcher,
                     start_coordinator=False)
    ids = []
    with TestClient(app) as client:

        def create():
            response = client.post("/api/projects", json={
                "project_type": "dast", "title": "collation", "entry_url": "http://target.test/",
                "account_mode": "none", "preferred_worker": WORKER, "runtime_profile": PROFILE,
            })
            assert response.status_code == 201, response.text
            ids.append(response.json()["project"]["id"])
            return ids[-1]

        yield SimpleNamespace(create=create, coordinator=app.state.services.coordinator, db=core_database)
    with core_database.transaction() as conn:
        for table in (
            tables.investigation_intent_edges, tables.investigation_intents, tables.investigation_hints,
            tables.investigation_facts, tables.investigation_goals, tables.investigation_dast_entries,
            tables.investigation_projects, tables.project_runs,
        ):
            conn.execute(delete(table).where(table.c.project_id.in_(ids)))
        conn.execute(delete(tables.projects).where(tables.projects.c.id.in_(ids)))


def test_the_schema_under_test_has_the_designed_collations(core_database):
    """Guards the premise: ascii_bin identifiers inside a utf8mb4_bin database."""
    with core_database.connection() as conn:
        default = conn.scalar(text("SELECT @@collation_database"))
        columns = conn.execute(text(
            "SELECT collation_name FROM information_schema.columns WHERE table_schema = DATABASE() "
            "AND table_name = 'project_runs' AND column_name IN ('run_id', 'project_id')")).scalars().all()
    assert default == "utf8mb4_bin"
    assert columns == ["ascii_bin", "ascii_bin"]


def test_a_new_dast_project_reconciles_into_a_decide_run(dast_rig):
    project_id = dast_rig.create()
    # tick() activates the project and reconciles it, but logs and swallows SQL errors;
    # calling reconcile_project directly lets a collation error surface as the failure.
    dast_rig.coordinator.tick()
    dast_rig.coordinator.reconcile_project(project_id)
    with dast_rig.db.connection() as conn:
        runs = list_runs(conn, project_id)
    assert [run.task_kind for run in runs] == ["decide"]


def test_an_exclusion_is_valid_only_when_it_cites_an_earlier_probe_of_the_same_asset(core_database):
    """The converted comparison still matches: a JSON-cited id equals the identifier column."""
    project = "proj_" + uuid4().hex
    reason = sorted(EXCLUSION_REASONS)[0]

    def observation(name, asset, run, attributes):
        return dict(id=name, project_id=project, asset_id=asset, run_id=run, attempt=1,
                    intent_id="i001", source_kind=attributes.get("source_kind"), summary=name,
                    attributes_json=attributes, created_at=utc_now())

    def exclusion(name, asset, cited):
        return observation(name, asset, "run-exclusion", {
            "source_kind": "agent_exclusion", "reason_code": reason,
            "rationale": "bounded evidence", "retest_when": "after a change",
            "probe_observation_id": cited})

    rows = [
        observation("obs_probe", "asset_1", "run-probe", {}),
        exclusion("obs_valid", "asset_1", "obs_probe"),
        exclusion("obs_dangling", "asset_1", "obs_missing"),
        exclusion("obs_other_asset", "asset_2", "obs_probe"),
    ]
    try:
        with core_database.transaction() as conn:
            for row in rows:  # inserted in order: a probe must precede the exclusion citing it
                conn.execute(insert(OBS).values(**row))
        with core_database.connection() as conn:
            valid = conn.execute(valid_exclusions(project).with_only_columns(OBS.c.id)).scalars().all()
    finally:
        with core_database.transaction() as conn:
            conn.execute(delete(OBS).where(OBS.c.project_id == project))
    assert valid == ["obs_valid"]
