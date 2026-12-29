"""One prompt build computes the heat projection once and publishes that same projection."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cyber_agent.core.projects.models import ProjectType
from cyber_agent.scenarios.investigation import scenario as module
from cyber_agent.scenarios.investigation.fgs import context, digests, pages
from cyber_agent.scenarios.investigation.fgs import heat as fgs_heat
from tests.binding_support import binding_stub


@pytest.mark.parametrize("kind", ["decide", "execute"])
def test_prompt_build_computes_heat_projection_once_and_publishes_it(monkeypatch, kind):
    detail = {"goals": [{"id": "g", "description": "goal"}], "intents": [{"id": "i1"}], "facts": []}
    projection = {"schema_version": 1, "cold_cards": []}
    heat = Mock(return_value=projection)
    publish = Mock()
    monkeypatch.setattr(module.repo, "detail", Mock(return_value=detail))
    monkeypatch.setattr(module.repo, "pending_triggers", Mock(return_value=[]))
    monkeypatch.setattr(fgs_heat, "heat_projection", heat)
    monkeypatch.setattr(context, "wake_view", Mock(return_value={}))
    monkeypatch.setattr(context, "products_slice", Mock(return_value={}))
    monkeypatch.setattr(pages, "prompt_context", Mock(return_value={}))
    monkeypatch.setattr(context, "encode", json.dumps)
    monkeypatch.setattr(digests, "publish", publish)
    monkeypatch.setattr(module.repo, "scope", Mock())
    monkeypatch.setattr(module.InvestigationScenario, "_worker_asset_history",
                        Mock(return_value={"assets": [], "more": None}))
    monkeypatch.setattr("cyber_agent.scenarios.investigation.findings.wake_reports", Mock(return_value={}))
    scenario = module.InvestigationScenario.__new__(module.InvestigationScenario)
    scenario.binding = binding_stub()
    scenario.project_type = ProjectType.DAST
    project = SimpleNamespace(id="p", capabilities=[])
    state = {
        "active_goal_id": "g", "origin_description": "o", "reason_checkpoint_revision": 0,
    }
    intent = {"id": "i1", "description": "step"} if kind == "execute" else None
    scenario._prompt_context(None, project, state, kind, intent)
    assert heat.call_count == 1
    publish.assert_called_once_with(None, "p", "g", projection)
