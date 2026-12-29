from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus, ProjectType
from cyber_agent.core.runs.coordinator import _CLEANUP_ACTIONS_PER_TICK
from tests.coordinator_support import rig as rig_fixture

rig = rig_fixture


def without_report_workspace(monkeypatch, project_type=ProjectType.DAST):
    """Every current scene keeps a report workspace; the coordinator still
    destroys a completed workspace of a scene that does not."""
    monkeypatch.setitem(CAPABILITIES, project_type, tuple(
        c for c in CAPABILITIES[project_type] if c != "report_workspace"
    ))


# cleanup_project keeps the workspace of report_workspace scenes (below).
@pytest.mark.parametrize(
    "status,destroy", [("failed", True), ("paused", False), ("completed", True)]
)
def test_automatic_cleanup_destroys_failed_and_completed_environments(
    rig, status, destroy
):
    class EmptyScalars(list):
        def all(self):
            return self
    rig.conn.execute.return_value.scalars.return_value = EmptyScalars()
    rig.conn.execute.return_value.all.return_value = [("project", status)]
    rig.conn.execute.return_value.first.return_value = None
    rig.coordinator.results.recover_pending = Mock()
    rig.coordinator._admit_waiting_projects = Mock()
    rig.coordinator.cleanup_project = Mock(return_value=(None, 0))
    rig.coordinator.tick()
    rig.coordinator.cleanup_project.assert_called_once_with(
        "project",
        destroy=destroy,
        preserve_quota=True,
        action_budget=_CLEANUP_ACTIONS_PER_TICK,
        resume_at=None,
    )


@pytest.mark.parametrize(
    "status,explicit,expected",
    [
        (ProjectStatus.FAILED, None, "stop"),
        (ProjectStatus.PAUSED, None, "stop"),
        # Report workspaces stay for reports; only deletion destroys them.
        (ProjectStatus.COMPLETED, None, "stop"),
        (ProjectStatus.FAILED, "destroy", "destroy"),
    ],
)
@pytest.mark.parametrize("project_type", [ProjectType.DAST])
def test_run_cancellation_preserves_report_workspace_unless_deleting(
    rig, monkeypatch, status, explicit, expected, project_type
):
    rig.owner.project_type = project_type
    rig.owner.status = status
    rig.local.run_id = "run"
    monkeypatch.setattr("cyber_agent.core.runs.coordinator.list_runs", lambda *args, **kwargs: [])
    rig.client.get_run.return_value = SimpleNamespace(
        status=SimpleNamespace(value="running")
    )
    rig.client.cancel_run.return_value = SimpleNamespace(
        status=SimpleNamespace(value="cancelled")
    )
    rig.coordinator.sync_run("run", environment_action=explicit)
    rig.client.cancel_run.assert_called_once_with(
        "run", "Project is not active", environment_action=expected
    )


@pytest.mark.parametrize(
    "status,expected",
    [
        # Without report_workspace, completion destroys the workspace,
        (ProjectStatus.COMPLETED, "destroy"),
        # while cancelling a failed project's Run only stops it; the reaper
        # destroys it afterwards (cleanup_project(destroy=True), below).
        (ProjectStatus.FAILED, "stop"),
    ],
)
def test_a_scene_without_report_workspace_destroys_only_a_completed_workspace(
    rig, monkeypatch, status, expected
):
    without_report_workspace(monkeypatch)
    assert "report_workspace" not in rig.owner.capabilities
    rig.owner.status = status
    rig.local.run_id = "run"
    monkeypatch.setattr("cyber_agent.core.runs.coordinator.list_runs", lambda *args, **kwargs: [])
    rig.client.get_run.return_value = SimpleNamespace(status=SimpleNamespace(value="running"))
    rig.client.cancel_run.return_value = SimpleNamespace(status=SimpleNamespace(value="cancelled"))
    rig.coordinator.sync_run("run")
    rig.client.cancel_run.assert_called_once_with(
        "run", "Project is not active", environment_action=expected
    )


@pytest.mark.parametrize("status", [ProjectStatus.COMPLETED, ProjectStatus.FAILED])
@pytest.mark.parametrize("project_type,retained", [
    (ProjectType.DAST, True), (ProjectType.DAST, False),
])
def test_automatic_cleanup_destroys_only_without_report_workspace(
    rig, monkeypatch, project_type, retained, status
):
    if not retained:
        without_report_workspace(monkeypatch, project_type)
    rig.owner.project_type = project_type
    rig.owner.status = status
    runs = [SimpleNamespace(
        task_kind="execute", run_id="r1", status="succeeded", environment_id="e1", context={}
    )]
    monkeypatch.setattr("cyber_agent.core.runs.coordinator.list_runs", lambda *args, **kwargs: runs)
    rig.coordinator.sync_run = Mock()
    rig.client.get_runs.return_value = []
    rig.client.get_environment.return_value = SimpleNamespace(state=SimpleNamespace(value="active"))
    rig.coordinator.cleanup_project("project", destroy=True, preserve_quota=True)
    if retained:
        rig.client.stop_environment.assert_called_once_with("e1")
        rig.client.destroy_environment.assert_not_called()
    else:
        rig.client.destroy_environment.assert_called_once_with("e1")


def test_cleanup_budget_resumes_at_the_next_run(rig, monkeypatch):
    rig.owner.status = ProjectStatus.FAILED
    runs = [
        SimpleNamespace(
            task_kind="execute", run_id="r1", status="succeeded", environment_id="e1", context={}
        ),
        SimpleNamespace(
            task_kind="execute", run_id="r2", status="succeeded", environment_id="e2", context={}
        ),
    ]
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.list_runs", lambda *args, **kwargs: runs
    )
    rig.coordinator.sync_run = Mock()
    rig.client.get_environment.return_value = SimpleNamespace(
        state=SimpleNamespace(value="destroyed")
    )
    leftover, spent = rig.coordinator.cleanup_project(
        "project", destroy=True, action_budget=1
    )
    assert leftover == ("run", "r2")
    assert spent == 1
    rig.coordinator.sync_run.assert_called_once_with(
        "r1", environment_action="destroy"
    )

    leftover, spent = rig.coordinator.cleanup_project(
        "project", destroy=True, action_budget=4, resume_at=leftover
    )
    assert leftover is None
    assert [call.args[0] for call in rig.coordinator.sync_run.call_args_list] == [
        "r1",
        "r2",
    ]
    assert spent == 3


@pytest.mark.parametrize("destroy", [False, True])
@pytest.mark.parametrize("budget", [3, 4])
def test_cleanup_environment_budget_makes_progress(rig, monkeypatch, destroy, budget):
    rig.owner.status = ProjectStatus.FAILED
    states = {f"e{i}": "active" for i in range(6)}
    runs = [
        SimpleNamespace(
            task_kind="execute", run_id=f"r{i}", status="succeeded", environment_id=env, context={}
        )
        for i, env in enumerate(states)
    ]
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.list_runs", lambda *args, **kwargs: runs
    )
    rig.coordinator.sync_run = Mock()
    rig.client.get_environment.side_effect = lambda env: SimpleNamespace(
        state=SimpleNamespace(value=states[env])
    )
    target = "destroyed" if destroy else "stopped"
    rig.client.destroy_environment.side_effect = lambda env: states.update(
        {env: "destroyed"}
    )
    rig.client.stop_environment.side_effect = lambda env: states.update({env: "stopped"})
    leftover = ("env", None)
    for _ in range(6):
        leftover, spent = rig.coordinator.cleanup_project(
            "project", destroy=destroy, action_budget=budget, resume_at=leftover
        )
        assert spent <= budget
        if leftover is None:
            break
    assert leftover is None
    assert set(states.values()) == {target}
    rig.coordinator.sync_run.assert_not_called()


def test_newest_finished_project_is_reaped_before_older_backlog(rig, monkeypatch):
    rig.owner.status = ProjectStatus.COMPLETED
    rig.conn.execute.return_value.first.return_value = None
    project_runs = {
        "old": [
            SimpleNamespace(
                task_kind="execute", run_id=f"old/r{i}",
                status="succeeded",
                environment_id=f"old/e{i}",
                context={},
            )
            for i in range(6)
        ],
        "new": [
            SimpleNamespace(
                task_kind="execute", run_id="new/r0", status="succeeded", environment_id="new/e0", context={}
            )
        ],
    }
    states = {
        run.environment_id: "active"
        for runs in project_runs.values()
        for run in runs
    }
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.list_runs",
        lambda conn, project, **kwargs: project_runs[project],
    )
    rig.coordinator.sync_run = Mock()
    rig.client.get_environment.side_effect = lambda env: SimpleNamespace(
        state=SimpleNamespace(value=states[env])
    )
    # DAST keeps its report workspace: completed environments are stopped.
    rig.client.stop_environment.side_effect = lambda env: states.update({env: "stopped"})
    rig.coordinator._reap_terminal_projects(
        [("old", "completed"), ("new", "completed")], set()
    )
    assert states["new/e0"] == "stopped"
    assert rig.coordinator._cleaned.get("new") == "completed"


def test_multi_environment_project_does_not_starve_later_cleanup(rig, monkeypatch):
    rig.owner.status = ProjectStatus.COMPLETED
    rig.conn.execute.return_value.first.return_value = None
    project_runs = {
        project: [
            SimpleNamespace(
                task_kind="execute", run_id=f"{project}/r{i}",
                status="succeeded",
                environment_id=f"{project}/e{i}",
                context={},
            )
            for i in range(count)
        ]
        for project, count in (("first", 6), ("later", 1))
    }
    states = {
        run.environment_id: "active"
        for runs in project_runs.values()
        for run in runs
    }
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.list_runs",
        lambda conn, project, **kwargs: project_runs[project],
    )
    rig.coordinator.sync_run = Mock()
    rig.client.get_environment.side_effect = lambda env: SimpleNamespace(
        state=SimpleNamespace(value=states[env])
    )
    # DAST keeps its report workspace: completed environments are stopped.
    rig.client.stop_environment.side_effect = lambda env: states.update({env: "stopped"})
    rows = [(project, "completed") for project in project_runs]
    for _ in range(12):
        rig.coordinator._reap_terminal_projects(rows, set())
    assert rig.coordinator._cleaned == dict(rows)
    assert set(states.values()) == {"stopped"}
    assert rig.coordinator._cleanup_resume is None


@pytest.mark.parametrize("destroy", [False, True])
def test_retained_environment_is_stopped_but_explicit_delete_still_destroys(
    rig, monkeypatch, destroy
):
    rig.owner.project_type = ProjectType.DAST
    rig.owner.status = ProjectStatus.FAILED
    rig.local.run_id = "run"
    rig.local.status = "failed"
    rig.local.environment_id = "environment"
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.list_runs", lambda *args, **kwargs: [rig.local]
    )
    rig.coordinator.sync_run = Mock()
    rig.client.get_environment.return_value = SimpleNamespace(
        state=SimpleNamespace(value="active")
    )
    rig.coordinator.cleanup_project("project", destroy=destroy)
    if destroy:
        rig.client.destroy_environment.assert_called_once_with("environment")
        rig.client.stop_environment.assert_not_called()
    else:
        rig.client.stop_environment.assert_called_once_with("environment")
        rig.client.destroy_environment.assert_not_called()


def test_budget_resume_never_cancels_active_report(rig, monkeypatch):
    rig.owner.status = ProjectStatus.PAUSED
    runs = [SimpleNamespace(task_kind="execute", run_id=f"r{i}", status="running", environment_id="original", context={}) for i in range(2)]
    report = SimpleNamespace(task_kind="report", run_id="report", status="running", environment_id="history", context={})
    runs.append(report)
    monkeypatch.setattr("cyber_agent.core.runs.coordinator.list_runs", lambda *a, **kw: runs)
    rig.conn.execute.return_value.first.return_value = ("report",)
    def sync(run_id, **kwargs):
        next(r for r in runs if r.run_id == run_id).status = "cancelled"
    rig.coordinator.sync_run = Mock(side_effect=sync)
    token, _ = rig.coordinator.cleanup_project("project", destroy=False, action_budget=1)
    assert token == ("run", "r1")
    token, _ = rig.coordinator.cleanup_project("project", destroy=False, action_budget=3, resume_at=token)
    assert token[0] == "env"
    assert [c.args[0] for c in rig.coordinator.sync_run.call_args_list] == ["r0", "r1"]
    assert report.status == "running"
    rig.client.stop_environment.assert_not_called()
    rig.client.destroy_environment.assert_not_called()
@pytest.mark.parametrize("explicit,cancels", [(None, False), ("destroy", True)])
def test_cancelled_run_without_environment_is_not_cancelled_again(
    rig, monkeypatch, explicit, cancels
):
    rig.owner.project_type = ProjectType.DAST
    rig.owner.status = ProjectStatus.FAILED
    rig.local.run_id = "run"
    monkeypatch.setattr("cyber_agent.core.runs.coordinator.list_runs", lambda *args: [])
    rig.client.get_run.return_value = SimpleNamespace(
        status=SimpleNamespace(value="cancelled"),
        attempts=[SimpleNamespace(environment_id=None)],
    )
    rig.client.cancel_run.return_value = rig.client.get_run.return_value
    rig.coordinator.sync_run("run", environment_action=explicit)
    assert rig.client.cancel_run.called is cancels
