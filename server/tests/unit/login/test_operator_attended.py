"""Project settings over real HTTP + SQLite: attended mode defaults off, is
changed through the shared settings route and controls ask_operator exposure."""

from types import SimpleNamespace

import pytest

from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
from cyber_agent.core.projects.repository import get_project
from cyber_agent.scenarios.investigation import operator_ask, settings
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.live_tools import tool_specs
from cyber_agent.scenarios.investigation.routes import router as project_router
from tests.unit.login.test_project_login import (  # noqa: F401
    A,
    enable_project_browser,
    world,
)


@pytest.fixture
def dast_world(request):
    instance = request.getfixturevalue("world")
    enable_project_browser(instance)
    instance.client.app.include_router(project_router)
    return instance


def exposed(w):
    with w.engine.connect() as conn:
        project = SimpleNamespace(id=A, capabilities=CAPABILITIES[ProjectType.DAST])
        questions = operator_ask.exposed(conn, project, "execute")
    names = {
        spec["name"]
        for spec in tool_specs("execute", DastBinding(), operator_questions=questions)
    }
    return "ask_operator" in names


def test_attended_mode_defaults_off_and_controls_exposure(dast_world):
    w = dast_world
    url = f"/api/projects/{A}/settings"
    # A row written without the column (as after the migration) is unattended.
    assert exposed(w) is False
    assert w.client.get(url).json()["operator_attended"] is False
    response = w.client.put(url, json={"operator_attended": True})
    assert response.status_code == 200, response.text
    assert response.json()["operator_attended"] is True
    with w.engine.connect() as conn:
        assert settings.load(conn, get_project(conn, A))["operator_attended"] is True
    assert exposed(w) is True
    assert w.client.put(url, json={"operator_attended": "yes"}).status_code == 422
    assert w.client.put(url, json={}).status_code == 422
    assert w.client.put(url, json={"operator_attended": False}).json()["operator_attended"] is False
    assert exposed(w) is False
    # The old per-setting route is gone.
    assert w.client.put(f"/api/projects/{A}/operator-attended", json={"operator_attended": True}).status_code in {404, 405}
