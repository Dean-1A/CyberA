from unittest.mock import Mock

import pytest
from sqlalchemy import select, update

from cyber_agent.core.runs.coordinator import _CLEANUP_ACTIONS_PER_TICK
from cyber_agent.persistence.tables import project_runs, projects


@pytest.mark.parametrize("historical", [False, True])
def test_history_is_skipped_without_disabling_normal_environment_recovery(
    investigation_app, monkeypatch, historical
):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    rig.coordinator.reconcile_project(project_id)
    with rig.db.transaction() as conn:
        run_id = conn.execute(
            select(project_runs.c.run_id).where(project_runs.c.project_id == project_id)
        ).scalar_one()
        conn.execute(
            update(project_runs)
            .where(project_runs.c.run_id == run_id)
            .values(
                status="succeeded",
                environment_id=None,
                context_json={"historical_import": {}} if historical else {},
            )
        )
        conn.execute(
            update(projects)
            .where(projects.c.id == project_id)
            .values(status="completed")
        )
    sync = Mock()
    cleanup = Mock(return_value=(None, 0))
    monkeypatch.setattr(rig.coordinator, "sync_run", sync)
    monkeypatch.setattr(rig.coordinator, "cleanup_project", cleanup)
    rig.coordinator.tick()
    if historical:
        assert not any(call.args[0] == run_id for call in sync.call_args_list)
        assert not any(call.args[0] == project_id for call in cleanup.call_args_list)
        assert rig.coordinator._cleaned[project_id] == "completed"
    else:
        sync.assert_any_call(run_id)
        cleanup.assert_any_call(
            project_id,
            # Terminal projects keep their environment; only leases are released.
            destroy=False,
            preserve_quota=True,
            action_budget=_CLEANUP_ACTIONS_PER_TICK,
            resume_at=None,
        )
        assert project_id not in rig.coordinator._cleaned
