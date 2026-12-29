"""Explicit opt-in disposable MySQL fixture; never uses the application DSN."""

import os
import tempfile
import time

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import OperationalError

from cyber_agent.persistence.database import Database, apply_schema

# Two Windows-specific temp problems push pytest's numbered scratch dirs into
# the repository root. First, Git-Bash exports TMP=/tmp, which Windows resolves
# to a nonexistent C:\tmp, so Python's tempfile falls back to the working
# directory. Second, sandboxed shells may deny writes outside the workspace, so
# even a healthy TMP loses tempfile's write probe with the same result. Fix the
# env first, then redirect basetemp to the first writable location OUTSIDE the
# repository; an explicit basetemp is wiped by pytest before every run, so
# scratch never accumulates.
if os.name == "nt":
    from pathlib import Path

    _temp_fallback = os.path.join(
        os.environ.get("LOCALAPPDATA")
        or os.path.join(os.path.expanduser("~"), "AppData", "Local"),
        "Temp",
    )
    if not os.path.isdir(_temp_fallback):
        _temp_fallback = os.path.join(os.path.expanduser("~"), ".pytest-tmp")
        os.makedirs(_temp_fallback, exist_ok=True)
    for _name in ("TMP", "TEMP"):
        if not os.environ.get(_name) or not os.path.isdir(os.environ[_name]):
            os.environ[_name] = _temp_fallback
            tempfile.tempdir = None  # re-resolve the cached tempdir

    def _basetemp_outside_repo():
        repo = Path(__file__).resolve().parents[1]
        default = Path(tempfile.gettempdir()).resolve()
        if default != repo and repo not in default.parents:
            return None  # system temp resolves outside the repo already
        candidates = []
        if os.environ.get("LOCALAPPDATA"):
            candidates.append(Path(os.environ["LOCALAPPDATA"]) / "Temp")
        candidates += [
            Path.home() / "AppData" / "Local" / "Temp",
            Path.home() / ".pytest-tmp",
            repo.parent / ".pytest-scratch",
        ]
        for candidate in candidates:
            if candidate == repo or repo in candidate.parents or candidate in repo.parents:
                continue
            try:
                candidate.mkdir(parents=True, exist_ok=True)
                probe = candidate / ".write-probe"
                probe.write_text("")
                probe.unlink()
            except OSError:
                continue
            return candidate / f"pytest-of-{repo.name}"
        return None

    def pytest_configure(config):
        if config.getoption("basetemp") is None:
            override = _basetemp_outside_repo()
            if override is not None:
                config.option.basetemp = str(override)


@pytest.fixture(scope="session")
def schema_database():
    url = os.environ.get("CYBER_AGENT_SCHEMA_TEST_DATABASE_URL")
    if not url:
        pytest.skip("dedicated MySQL schema test DSN is not configured")
    if os.environ.get("PYTEST_XDIST_WORKER"):
        pytest.fail("shared MySQL fixture requires serial execution (omit -n)")
    database = Database(url)
    for attempt in range(60):
        try:
            with database.connection() as conn:
                present = set(inspect(conn).get_table_names())
            break
        except OperationalError:
            if attempt == 59:
                raise
            time.sleep(0.5)
    if not present:
        apply_schema(database)
    database.verify_schema()
    try:
        yield database
    finally:
        database.dispose()


@pytest.fixture
def core_database(schema_database):
    from tests.model_settings_support import preserve_shared_settings

    with preserve_shared_settings(schema_database):
        yield schema_database


@pytest.fixture
def investigation_app(core_database):
    """A Server over the shared investigation loop; create() makes DAST projects."""
    from types import SimpleNamespace

    from fastapi.testclient import TestClient
    from sqlalchemy import delete

    from cyber_agent.app import create_app
    from cyber_agent.core.runs.client import DispatcherServerConfig
    from cyber_agent.persistence import tables
    from tests.model_settings_support import configure_models
    from tests.support import FakeDispatcher

    configure_models(core_database)
    dispatcher = FakeDispatcher(core_database)
    config = DispatcherServerConfig(
        base_url="http://dispatcher.test", token="client", callback_token="callback",
        runtime_kind="docker", runtime_profile="dast-local"
    )
    app = create_app(
        database=core_database,
        dispatcher_config=config,
        dispatcher_client=dispatcher,
        start_coordinator=False,
    )
    ids = []
    with TestClient(app) as client:

        def create(*, admit=True, **overrides):
            response = client.post(
                "/api/projects",
                json={
                    "project_type": "dast",
                    "title": "challenge",
                    "entry_url": "https://target.test/",
                    "scope_note": "find a vulnerability",
                    **overrides,
                },
            )
            assert response.status_code == 201, response.text
            project_id = response.json()["project"]["id"]
            ids.append(project_id)
            if admit:
                coordinator = app.state.services.coordinator
                coordinator._capacity_admission.refresh(dispatcher)
                coordinator._admit_waiting_projects()
                return client.get(f"/api/projects/{project_id}").json()
            return response.json()

        yield SimpleNamespace(
            app=app,
            client=client,
            dispatcher=dispatcher,
            coordinator=app.state.services.coordinator,
            db=core_database,
            create=create,
            ids=ids,
        )
    with core_database.transaction() as conn:
        from sqlalchemy import select

        from cyber_agent.scenarios.investigation.assets.service import delete_products

        for project_id in ids:
            if conn.execute(select(tables.projects.c.id).where(tables.projects.c.id == project_id)).first():
                delete_products(conn, project_id)
        # DAST keeps scene rows (ledgers, entries, digests) in
        # their own tables; clear every project-scoped table, children first.
        for table in reversed(tables.metadata.sorted_tables):
            if "project_id" in table.c:
                conn.execute(delete(table).where(table.c.project_id.in_(ids)))
        conn.execute(delete(tables.projects).where(tables.projects.c.id.in_(ids)))
