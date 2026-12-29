from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cyber_agent.core.model_settings import SettingsView
from cyber_agent.core.projects.models import (
    CAPABILITIES,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.core.projects.service import ProjectService
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.runs.coordinator import RunCoordinator
from cyber_agent.core.scenarios import ScenarioRegistry
from tests.model_settings_support import capacity_example


class Owner(SimpleNamespace):
    @property
    def capabilities(self):
        return CAPABILITIES[self.project_type]


@pytest.fixture
def rig(monkeypatch):
    adapters = [Mock(project_type=kind) for kind in ProjectType]
    registry = ScenarioRegistry(adapters)
    conn, db, client = Mock(), Mock(namespace="default"), Mock()
    conn.execute.return_value.first.return_value = None
    db.connection.side_effect = lambda: nullcontext(conn)
    db.transaction.side_effect = lambda: nullcontext(conn)
    config = DispatcherServerConfig(base_url="", token="", callback_token="")
    client.get_llm_capacity.side_effect = capacity_example
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.load_settings", lambda *a: SettingsView()
    )
    coordinator = RunCoordinator(db, registry, config, client=client)
    service = ProjectService(db, registry, coordinator)
    owner = Owner(
        id="project", project_type=ProjectType.DAST, status=ProjectStatus.ACTIVE
    )
    local = SimpleNamespace(
        project_id=owner.id, task_kind="execute", status="queued", context={}, spec=object()
    )
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.get_project", lambda *a, **k: owner
    )
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.get_run", lambda *a, **k: local
    )
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.lock_run", lambda *a, **k: (owner, local)
    )
    observe = Mock()
    monkeypatch.setattr("cyber_agent.core.runs.coordinator.observe_run", observe)
    yield SimpleNamespace(
        registry=registry,
        coordinator=coordinator,
        service=service,
        owner=owner,
        local=local,
        client=client,
        db=db,
        conn=conn,
        observe=observe,
    )
    coordinator.close()
