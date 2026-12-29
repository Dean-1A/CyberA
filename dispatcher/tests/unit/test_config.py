import re
from pathlib import Path

import pytest
import yaml

from agent_dispatcher.config import DispatcherConfig

DEPLOY_DIR = Path(__file__).resolve().parents[2] / "deploy"


def shipped_environment(monkeypatch, path):
    """Dummy values for every variable the shipped config requires."""
    for variable in re.findall(r"\$\{([A-Z_]+)\}", path.read_text()):
        monkeypatch.setenv(variable, "test-value")
    monkeypatch.setenv("DISPATCHER_LLM_ADMIN_TOKEN", "dummy-admin-token-only")
    monkeypatch.setenv(
        "DISPATCHER_LLM_MASTER_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    )
    monkeypatch.setenv("DISPATCHER_GATEWAY_IDENTITY_TOKEN", "dummy-gateway-identity-token-for-tests")


def test_deployment_defaults_and_overrides(monkeypatch):
    path = DEPLOY_DIR / "dispatcher.dast.yaml"
    shipped_environment(monkeypatch, path)
    loaded = DispatcherConfig.load(path)
    for worker in loaded.worker_profiles.values():
        assert not {"PI_API", "PI_MODEL", "PI_API_KEY", "PI_MAX_TOKENS"} & worker.env.keys()
    assert loaded.runtime_profiles["dast-local"].image == "dast-worker:local"
    monkeypatch.setenv("DAST_WORKER_IMAGE", "dast-worker:release")
    assert DispatcherConfig.load(path).runtime_profiles["dast-local"].image == "dast-worker:release"
    monkeypatch.delenv("DISPATCHER_DEPLOYMENT_ID")
    with pytest.raises(
        ValueError,
        match="missing Dispatcher environment variables: DISPATCHER_DEPLOYMENT_ID",
    ):
        DispatcherConfig.load(path)


def test_shipped_config_runs_dast_with_the_project_browser(monkeypatch):
    from agent_dispatcher.runs.admission import provides_browser_service

    path = DEPLOY_DIR / "dispatcher.dast.yaml"
    shipped_environment(monkeypatch, path)
    loaded = DispatcherConfig.load(path)
    browsers = [name for name, p in loaded.runtime_profiles.items() if provides_browser_service(p)]
    assert browsers == ["dast-project-browser"]
    assert loaded.worker_profiles["pi-browser"].runtime_profiles == browsers
    assert loaded.approval_profiles.keys() == {"dast"}
    assert loaded.gateway_identity_token is not None
    skills = Path(__file__).resolve().parents[3] / "container/dast/skills"
    for name, profile in loaded.runtime_profiles.items():
        # Skills come from the image (Dockerfile COPY of the dast skills context).
        assert all(Path(s).parent == Path("/etc/agent-dispatcher/dast-skills") for s in profile.skills)
        if skills.is_dir():
            assert {Path(s).name for s in profile.skills} <= {p.name for p in skills.iterdir()}
        assert bool(profile.skills) == (name == "dast-project-browser")
        assert "PI_WEB_SEARCH_TOKEN" not in profile.env
    for worker in loaded.worker_profiles.values():
        assert "PI_WEB_SEARCH_TOKEN" not in worker.env


def write_config(tmp_path, config, env):
    payload = config.model_dump(mode="json")
    payload["llm_registry"]["admin_token"] = (
        config.llm_registry.admin_token.get_secret_value()
    )
    payload["llm_registry"]["master_key"] = (
        config.llm_registry.master_key.get_secret_value()
    )
    payload["worker_profiles"]["pi-primary"]["env"] = env
    path = tmp_path / "dispatcher.yaml"
    path.write_text(yaml.safe_dump(payload, default_style='"'))
    return path


def test_environment_expansion_is_single_pass(monkeypatch, tmp_path, config):
    monkeypatch.setenv("TEST_CONFIG_SECRET", "key-${NOT_A_REFERENCE}-$LITERAL")
    monkeypatch.setenv("TEST_CONFIG_VALUE", "configured")
    monkeypatch.delenv("TEST_CONFIG_EMPTY", raising=False)
    path = write_config(
        tmp_path,
        config,
        {
            "secret": "${TEST_CONFIG_SECRET}",
            "bare": "$TEST_CONFIG_VALUE",
            "braced": "${TEST_CONFIG_VALUE}",
            "empty_default": "${TEST_CONFIG_EMPTY:-}",
            "literal": "cost $5",
        },
    )
    assert DispatcherConfig.load(path).worker_profiles["pi-primary"].env == {
        "secret": "key-${NOT_A_REFERENCE}-$LITERAL",
        "bare": "configured",
        "braced": "configured",
        "empty_default": "",
        "literal": "cost $5",
    }


def test_missing_required_variables_are_sorted_and_unique(
    monkeypatch, tmp_path, config
):
    for variable in ("TEST_CONFIG_A", "TEST_CONFIG_Z"):
        monkeypatch.delenv(variable, raising=False)
    path = write_config(
        tmp_path,
        config,
        {
            "value": "${TEST_CONFIG_Z}/$TEST_CONFIG_A/${TEST_CONFIG_Z}",
        },
    )
    with pytest.raises(ValueError) as error:
        DispatcherConfig.load(path)
    assert str(error.value) == (
        "missing Dispatcher environment variables: TEST_CONFIG_A, TEST_CONFIG_Z"
    )
