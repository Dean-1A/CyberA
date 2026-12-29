"""Project admission, durable queue order and execution budgets on real MySQL."""

from datetime import timedelta

from sqlalchemy import select, update

from cyber_agent.core.projects.models import (
    ProjectStatus,
)
from cyber_agent.core.projects.repository import get_project, set_status
from cyber_agent.core.runs.coordinator import RunCoordinator
from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import model_settings, project_runs, projects


def limits(rig, **overrides):
    with rig.db.transaction() as conn:
        conn.execute(update(model_settings).values(admission_json={
            "max_running_projects": 1, "max_active_runs": 5, **overrides,
        }))


def create(rig):
    return rig.create(admit=False)["project"]["id"]


def state(rig, identity):
    with rig.db.connection() as conn:
        return get_project(conn, identity)


def test_fifo_queue_backfill_and_resume_at_tail(investigation_app):
    rig = investigation_app
    limits(rig)
    first, second, third = [create(rig) for _ in range(3)]
    assert all(state(rig, pid).status is ProjectStatus.WAITING for pid in rig.ids)
    rig.coordinator.tick()
    assert [state(rig, pid).status for pid in rig.ids] == [
        ProjectStatus.ACTIVE, ProjectStatus.WAITING, ProjectStatus.WAITING,
    ]
    with rig.db.connection() as conn:
        assert not list_runs(conn, second) and not list_runs(conn, third)
    assert rig.client.put(f"/api/projects/{first}/status", json={"status": "paused"}).status_code == 200
    response = rig.client.put(f"/api/projects/{first}/status", json={"status": "active"})
    assert response.json()["status"] == "waiting"
    assert state(rig, first).queued_at > state(rig, third).queued_at
    rig.coordinator.tick()
    assert state(rig, second).status is ProjectStatus.ACTIVE
    assert state(rig, first).status is ProjectStatus.WAITING
    # Completing the whole project releases its project slot.
    rig.coordinator.pause_project(second)
    with rig.db.transaction() as conn:
        set_status(conn, second, ProjectStatus.COMPLETED)
    rig.coordinator.tick()
    assert state(rig, third).status is ProjectStatus.ACTIVE


def test_long_queue_and_pause_preserve_execution_budget(investigation_app):
    rig = investigation_app
    limits(rig, max_running_projects=0)
    identity = create(rig)
    with rig.db.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == identity).values(
            created_at=utc_now() - timedelta(days=7),
            queued_at=utc_now() - timedelta(days=7),
        ))
    rig.coordinator.tick()
    assert state(rig, identity).status is ProjectStatus.WAITING
    limits(rig)
    rig.coordinator.tick()
    active = state(rig, identity)
    assert active.status is ProjectStatus.ACTIVE
    assert active.elapsed_execution_seconds(utc_now()) < 30
    with rig.db.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == identity).values(
            started_at=utc_now() - timedelta(seconds=90),
        ))
    rig.coordinator.pause_project(identity)
    paused = state(rig, identity)
    assert 90 <= paused.execution_seconds < 100
    assert paused.started_at is None
    rig.client.put(f"/api/projects/{identity}/status", json={"status": "active"})
    with rig.db.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == identity).values(
            queued_at=utc_now() - timedelta(days=7),
        ))
    rig.coordinator.tick()
    resumed = state(rig, identity)
    assert resumed.status is ProjectStatus.ACTIVE
    assert 90 <= resumed.elapsed_execution_seconds(utc_now()) < 120


def test_stage_gap_keeps_project_slot_and_queue_survives_restart(investigation_app):
    rig = investigation_app
    limits(rig)
    first, second = [create(rig) for _ in range(2)]
    rig.coordinator._capacity_admission.refresh(rig.dispatcher)
    rig.coordinator._admit_waiting_projects()
    with rig.db.connection() as conn:
        assert not list_runs(conn, first)
    replacement = RunCoordinator(
        rig.db, rig.coordinator.scenarios, rig.coordinator.config, client=rig.dispatcher,
    )
    try:
        replacement.tick()
        assert state(rig, first).status is ProjectStatus.ACTIVE
        assert state(rig, second).status is ProjectStatus.WAITING
    finally:
        replacement.close()


def test_waiting_projects_can_be_paused_and_deleted_without_dispatch(investigation_app):
    rig = investigation_app
    limits(rig)
    paused, deleted = [create(rig) for _ in range(2)]
    assert rig.client.put(f"/api/projects/{paused}/status", json={"status": "paused"}).status_code == 200
    assert rig.client.delete(f"/api/projects/{deleted}").status_code == 204
    rig.coordinator.tick()
    assert state(rig, paused).status is ProjectStatus.PAUSED
    assert rig.dispatcher.specs == []
    with rig.db.connection() as conn:
        assert not conn.execute(select(project_runs.c.run_id)).first()
