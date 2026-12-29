"""任务类型各自限流；跨类型仍共享全局额度，收口占位不能漏算。"""

from types import SimpleNamespace

import pytest
from sqlalchemy import delete

from cyber_agent.core.model_settings import ModelSettingsStore, SettingsChange
from cyber_agent.core.projects.models import Project, ProjectType, new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.runs.coordinator import RunCoordinator
from cyber_agent.core.runs.repository import freeze_run
from cyber_agent.core.scenarios import ScenarioRegistry
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_runs, projects
from tests.integration.test_run_coordinator import Scenario
from tests.model_settings_support import directory_example


@pytest.fixture
def admission_rig(core_database):
    db = core_database
    scenes = [Scenario(kind) for kind in ProjectType]
    coordinator = RunCoordinator(
        db,
        ScenarioRegistry(scenes),
        DispatcherServerConfig(
            base_url="http://unused.test", token="dummy", callback_token="dummy"
        ),
    )
    coordinator._capacity_admission = SimpleNamespace(
        total=lambda: 5, available=lambda: 5, current=lambda: object()
    )
    created = []

    def create(kind, pending=False, *, waiting=False):
        project = Project(
            id=new_project_id(),
            project_type=kind,
            title="local test",
            status="waiting" if waiting else "active",
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        with db.transaction() as conn:
            insert_project(conn, project)
            if pending:
                draft = coordinator.scenarios.get(kind).reconcile(conn, project, 1)[0]
                freeze_run(conn, project, draft)
        created.append(project.id)
        return project

    store = ModelSettingsStore(db)

    def configure(**overrides):
        admission = dict(
            max_active_runs="auto",
            max_running_projects=5,
            scenarios={
                "dast": dict(
                    max_active_runs=4, max_running_projects=2, project_run_limit=4
                ),
            },
        )
        admission.update(overrides)
        store.apply(
            SettingsChange(expected_version=store.get().version, admission=admission),
            directory_example(),
        )

    def capacity(project):
        with db.connection() as conn:
            return coordinator.capacity(conn, project)

    try:
        configure()
        yield SimpleNamespace(
            db=db,
            coordinator=coordinator,
            create=create,
            configure=configure,
            capacity=capacity,
        )
    finally:
        coordinator.close()
        with db.transaction() as conn:
            conn.execute(
                delete(project_runs).where(project_runs.c.project_id.in_(created))
            )
            conn.execute(delete(projects).where(projects.c.id.in_(created)))


def test_parallel_setting_shares_project_environment(investigation_app):
    from cyber_agent.core.runs.models import PENDING_STATUSES
    from cyber_agent.core.runs.repository import list_runs
    from tests.integration.test_agent_budgets import yield_run
    from tests.integration.test_orchestrator import next_run, seed_fact
    from tests.support import live_call, submit

    rig = investigation_app
    store = rig.app.state.services.model_settings
    saved = store.get()
    store.apply(
        SettingsChange(
            expected_version=saved.version,
            stage_routes=saved.stage_routes,
            admission={"scenarios": {"dast": {"project_run_limit": 3}}},
        ),
        directory_example(),
    )
    project_id = rig.create()["project"]["id"]
    seed_fact(rig, project_id)
    decide = next_run(rig, project_id, "decide")
    added = live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {"title": "step", "from_facts": ["f001"], "description": "first"},
                {"title": "step", "from_facts": ["f001"], "description": "second"},
            ]
        },
        "add_2",
    )
    assert added.status_code == 200, added.text
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "two steps"}
    ).json()["accepted"]
    rig.coordinator.reconcile_project(project_id)
    with rig.db.connection() as conn:
        branches = [
            r
            for r in list_runs(conn, project_id)
            if r.status in PENDING_STATUSES and r.task_kind == "execute"
        ]
    assert len(branches) == 2
    assert {r.spec.runtime.environment_key for r in branches} == {
        f"cyber-agent/{project_id}"
    }
    assert all(r.spec.runtime == decide.spec.runtime for r in branches)
    assert all(r.spec.runtime.workspace is not None for r in branches)
    yield_run(rig, branches[0])
    rig.coordinator.reconcile_project(project_id)
    with rig.db.connection() as conn:
        conclude = next(
            r
            for r in list_runs(conn, project_id)
            if r.task_kind == "execute_conclude"
            and r.spec.resume_session_from == branches[0].run_id
        )
    assert conclude.spec.runtime == branches[0].spec.runtime
    assert conclude.spec.resume_session_from == branches[0].run_id


def test_per_project_limit_is_independent(admission_rig):
    rig = admission_rig
    rig.configure(
        scenarios={
            "dast": {"project_run_limit": 3},
        }
    )
    for kind, limit in [
        (ProjectType.DAST, 3),
    ]:
        assert rig.capacity(rig.create(kind)) == limit
