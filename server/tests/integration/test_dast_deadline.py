from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import delete, insert, update

from cyber_agent.core.projects.models import ProjectStatus, new_project_id
from cyber_agent.core.projects.repository import get_project, insert_project, set_status
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_runs, projects
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.scenario import (
    RESULT_COMMITTING_GRACE_SECONDS,
    InvestigationScenario,
)
from tests.binding_support import project_stub


@pytest.fixture
def owner_id(core_database):
    ids = []

    def fresh():
        pid = new_project_id()
        ids.append(pid)
        return pid

    yield fresh
    with core_database.transaction() as conn:
        for pid in ids:
            row = conn.scalar(
                projects.select()
                .with_only_columns(projects.c.id)
                .where(projects.c.id == pid)
            )
            if row is not None:
                repo.delete_project(conn, pid)
                conn.execute(
                    delete(project_runs).where(project_runs.c.project_id == pid)
                )
                conn.execute(delete(projects).where(projects.c.id == pid))


def test_prepared_result_wins_and_pending_directions_survive_deadline(
    core_database, monkeypatch, owner_id
):
    scene = InvestigationScenario(
        core_database, SimpleNamespace(project_timeout_seconds=30), DastBinding()
    )
    monkeypatch.setattr(scene, "execution_budget", lambda conn: 30)
    now = utc_now()
    with core_database.transaction() as conn:
        project = project_stub(
            id=owner_id(),
            project_type="dast",
            started_at=now - timedelta(seconds=60),
        )
        insert_project(conn, project)
        repo.create_project(
            conn, project, {"origin": "controlled target", "goal": "test authorization"}
        )
        step = repo.create_intent(
            conn, project.id, ["origin"], "revisit one object", "test"
        )
        conn.execute(
            insert(project_runs).values(
                run_id=project.id + "/execute",
                project_id=project.id,
                scenario="dast",
                task_kind="execute",
                worker_profile="test",
                status="result_committing",
                spec_json={},
                spec_sha256="0" * 64,
                context_json={},
                created_at=now,
                updated_at=now,
            )
        )
        assert scene.expire_project(conn, project)
        assert get_project(conn, project.id).status == ProjectStatus.ACTIVE
        conn.execute(
            update(project_runs)
            .where(project_runs.c.project_id == project.id)
            .values(updated_at=now - timedelta(seconds=RESULT_COMMITTING_GRACE_SECONDS + 1))
        )
        assert scene.expire_project(conn, project)
    with core_database.transaction() as conn:
        current = get_project(conn, project.id, lock=True)
        assert current.status == ProjectStatus.TIMED_OUT
        assert scene.expire_project(conn, current)
        summary = repo.detail(conn, project.id)["deadline_summary"]
        assert summary["budget_seconds"] == 30 and summary["execution_seconds"] >= 60
        assert summary["unfinished_steps"][0]["id"] == step["id"]
        assert not summary["findings"]
    with core_database.transaction() as conn:
        p = project_stub(id=owner_id(), project_type="dast", started_at=now)
        insert_project(conn, p)
        repo.create_project(conn, p, {"origin": "controlled", "goal": "test"})
        assert not scene.expire_project(conn, p)
        for status in (ProjectStatus.PAUSED, ProjectStatus.COMPLETED):
            final = set_status(conn, p.id, status)
            assert (
                scene.expire_project(conn, final)
                and get_project(conn, p.id).status == status
            )


def test_timeout_notification_is_sent_once_across_restart(
    core_database, monkeypatch, owner_id
):
    p = project_stub(id=owner_id(), project_type="dast")
    with core_database.transaction() as conn:
        insert_project(conn, p)
        repo.create_project(conn, p, {"origin": "controlled", "goal": "timed test"})
        set_status(conn, p.id, ProjectStatus.TIMED_OUT)
    sent = []
    for _ in range(2):
        scenario = InvestigationScenario(
            core_database, SimpleNamespace(), DastBinding()
        )
        # Isolate the snapshot from other integration projects and webhooks.
        monkeypatch.setattr(
            "cyber_agent.scenarios.investigation.scenario.list_projects",
            lambda conn, **kw: [get_project(conn, p.id)],
        )
        scenario.notifier = SimpleNamespace(
            notify_project=lambda summary: sent.append(summary.id)
        )
        scenario.notify_transitions()
        scenario.notify_transitions()
    assert sent == [p.id]


def test_committed_completion_wins_concurrent_deadline_tick(
    core_database, monkeypatch, owner_id
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    p = project_stub(id=owner_id(), project_type="dast", execution_seconds=60)
    scene = InvestigationScenario(core_database, SimpleNamespace(), DastBinding())
    monkeypatch.setattr(scene, "execution_budget", lambda conn: 60)
    with core_database.transaction() as conn:
        insert_project(conn, p)
        repo.create_project(conn, p, {"origin": "fixture", "goal": "accepted result"})
    attempting = Event()

    def tick():
        with core_database.transaction() as conn:
            attempting.set()
            current = get_project(conn, p.id, lock=True)
            scene.expire_project(conn, current)
            return get_project(conn, p.id).status

    with ThreadPoolExecutor(max_workers=1) as pool:
        with core_database.transaction() as conn:
            get_project(conn, p.id, lock=True)
            pending = pool.submit(tick)
            assert attempting.wait(timeout=5)
            set_status(conn, p.id, ProjectStatus.COMPLETED)
        assert pending.result(timeout=10) == ProjectStatus.COMPLETED
