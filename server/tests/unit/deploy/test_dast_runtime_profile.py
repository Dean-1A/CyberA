"""DAST's base runtime profile comes from one setting; pinned and resumed runtimes never follow it.

Traffic recording is configured on the Dispatcher runtime profile (egress_proxy);
the Server has no egress switch.
"""

import os
from types import SimpleNamespace

import pytest

from cyber_agent.core.model_settings import SettingsView
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.scenarios.investigation import browser_policy, scenario_drafting
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation.dast import adapter as dast


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in tuple(os.environ):
        if name.startswith("CYBER_AGENT_DAST_"):
            monkeypatch.delenv(name)
    monkeypatch.delenv("CYBER_AGENT_FEISHU_WEBHOOK_URL", raising=False)


@pytest.fixture
def config():
    return DispatcherServerConfig(
        base_url="", token="", callback_token="", runtime_profile="global-base"
    )


@pytest.mark.parametrize("base, expected", [
    (None, "dast-local"), ("custom-base", "custom-base"), ("", ""), (" untrimmed ", " untrimmed "),
])
def test_base_profile_lookup_is_exact(monkeypatch, config, base, expected):
    if base is not None:
        monkeypatch.setenv("CYBER_AGENT_DAST_RUNTIME_PROFILE", base)
    instance = dast.DastScenario(object(), config)
    try:
        assert instance.config.runtime_profile == expected
        assert config.runtime_profile == "global-base"
    finally:
        instance.close()


def test_retired_egress_switch_has_no_effect(monkeypatch, config):
    monkeypatch.setenv("CYBER_AGENT_DAST_EGRESS_PROXY_ENABLED", "true")
    monkeypatch.setenv("CYBER_AGENT_DAST_EGRESS_PROXY_RUNTIME_PROFILE", "dast-ua-transparent")
    instance = dast.DastScenario(object(), config)
    try:
        assert instance.config.runtime_profile == "dast-local"
    finally:
        instance.close()


def scenario_for(monkeypatch, config):
    instance = dast.DastScenario(object(), config)
    monkeypatch.setattr(instance, "project_limit", lambda conn: 2)
    monkeypatch.setattr(instance, "_prompt", lambda *args: "verify target")
    return instance


def test_resume_preserves_existing_runtime(monkeypatch, config):
    monkeypatch.setattr(scenario_drafting, "stage_models", lambda *a, **kw: ["m1"])
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    project = SimpleNamespace(id="proj_" + "a" * 32, preferred_worker=None,
                              elapsed_execution_seconds=lambda now: 0)
    intent = {"id": "i001", "execution_json": {}}
    original = scenario_for(monkeypatch, config)
    try:
        pin = browser_policy.default_runtime(project.id, original.config)
        state = {"active_goal_id": "g001", "frontier_revision": 1, "workspace_url": None,
                 "runtime_spec_json": pin.model_dump(mode="json")}
        draft = original.draft_run(None, project, state, [], "execute", intent)
    finally:
        original.close()
    parent = SimpleNamespace(run_id=draft.spec.run_id, spec=draft.spec, status="yielded",
                             worker_profile=draft.spec.worker_profile, context={})
    monkeypatch.setenv("CYBER_AGENT_DAST_RUNTIME_PROFILE", "new-base")
    updated = scenario_for(monkeypatch, config)
    try:
        # The project pin, not the changed default, decides fresh Runs too.
        fresh = updated.draft_run(None, project, state, [], "execute", intent)
        assert fresh.spec.runtime == pin
        resumed = updated.draft_run(
            None, project, state, [parent], "execute_conclude", intent, resume=parent.run_id
        )
        assert resumed.spec.runtime == parent.spec.runtime
        assert resumed.spec.runtime.profile == "dast-local"
        assert resumed.spec.resume_session_from == parent.run_id
    finally:
        updated.close()
