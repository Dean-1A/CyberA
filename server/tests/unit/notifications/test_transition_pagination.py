from contextlib import nullcontext
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cyber_agent.core.projects.models import Project, ProjectStatus, ProjectType
from cyber_agent.notifications.feishu import TerminalProjectTracker
from cyber_agent.scenarios.investigation import scenario as module


@pytest.mark.parametrize("count", [0, 1000, 1001, 2000, 2001])
def test_notification_scan_covers_all_pages_without_replaying_history(monkeypatch, count):
    now = datetime.now(timezone.utc)
    projects = [
        Project(
            id=f"proj_{index:032x}",
            project_type=ProjectType.DAST,
            title=f"task {index}",
            status=ProjectStatus.COMPLETED,
            created_at=now,
            updated_at=now,
        )
        for index in range(count)
    ]
    conn = object()
    offsets = []

    def list_projects(connection, *, project_type, limit, offset):
        assert connection is conn
        assert project_type is ProjectType.DAST
        assert limit == 1000
        offsets.append(offset)
        return projects[offset : offset + limit]

    monkeypatch.setattr(module, "list_projects", list_projects)
    monkeypatch.setattr(module.repo, "rows", lambda *args: [])
    monkeypatch.setattr(module, "list_runs", lambda *args: [])
    monkeypatch.setattr(module, "_finding_summary", lambda conn, project_id: {})
    scenario = SimpleNamespace(
        database=SimpleNamespace(connection=lambda: nullcontext(conn)),
        project_type=ProjectType.DAST,
        terminal_tracker=TerminalProjectTracker(),
        notifier=Mock(),
        model_error_alerter=None,
    )
    def notify():
        module.InvestigationScenario.notify_transitions(scenario)

    notify()
    assert offsets == list(range(0, count + 1, 1000))
    scenario.notifier.notify_project.assert_not_called()
    notify()
    scenario.notifier.notify_project.assert_not_called()

    if not projects:
        return
    projects[-1] = projects[-1].model_copy(update={"status": ProjectStatus.ACTIVE})
    notify()
    scenario.notifier.notify_project.assert_not_called()
    for status in (ProjectStatus.COMPLETED, ProjectStatus.FAILED):
        projects[-1] = projects[-1].model_copy(update={"status": status})
        notify()
        scenario.notifier.notify_project.assert_called_once()
        summary = scenario.notifier.notify_project.call_args.args[0]
        assert summary.id == projects[-1].id
        assert summary.status == status
        scenario.notifier.reset_mock()
        notify()
        scenario.notifier.notify_project.assert_not_called()
