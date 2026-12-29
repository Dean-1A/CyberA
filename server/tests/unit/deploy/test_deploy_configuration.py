"""Offline contracts for the single local DAST deployment configuration."""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[4]
LOCAL = ROOT / "deploy/local"


def env_example(name):
    return dict(
        line.split("=", 1)
        for line in (LOCAL / name).read_text().splitlines()
        if line and not line.startswith("#")
    )


SERVICE_PROFILES = {"dast-project-browser"}


@pytest.fixture
def config():
    return yaml.safe_load((LOCAL / "dispatcher.yaml").read_text())


def test_dast_runtime_profiles_and_env_references(config):
    env = env_example("server.env.example")
    profiles = config["runtime_profiles"]
    assert "runtime_kind" not in config  # No global backend override.
    assert profiles["dast-local"] == {
        "backend": "docker",
        "egress_policy": "target",
        "image": "${DAST_WORKER_IMAGE:-dast-worker:local}",
        "network_mode": "bridge",
    }
    assert env["CYBER_AGENT_DAST_RUNTIME_KIND"] == "docker"
    assert env["CYBER_AGENT_DAST_RUNTIME_PROFILE"] == "dast-local"
    # No deployment-wide profile: each scene names its own.
    assert "CYBER_AGENT_DISPATCHER_RUNTIME_PROFILE" not in env
    worker = config["worker_profiles"]["pi-primary"]
    assert set(worker["runtime_profiles"]) == set(profiles) - SERVICE_PROFILES
    assert "mcp_profiles" not in config


def test_project_browser_service_profile_is_explicit(config):
    runtime = config["runtime_profiles"]["dast-project-browser"]
    worker = config["worker_profiles"]["pi-browser"]
    assert runtime["backend"] == "docker"
    assert runtime["env"]["CYBER_AGENT_BROWSER_SERVICE"] == "1"
    assert runtime["env"]["CYBER_AGENT_BROWSER_LAUNCH_MODE"] == "desktop"
    assert runtime["options"]["browser_state_volume"] is True
    assert runtime["options"]["command"] == [
        "node",
        "/opt/cyberagent-browser/browser-service-server.mjs",
    ]
    assert runtime["image"] == (
        "${DAST_BROWSER_WORKER_IMAGE:-cyberagent-dast-worker:project-browser-recorded}"
    )
    assert worker["runtime_profiles"] == sorted(SERVICE_PROFILES)
    assert worker["env"]["PI_AGENT_DIR_SEED"] == "/tmp/pi-agent-home/.pi/agent"
    for profile in config["worker_profiles"].values():
        assert not any(key.startswith("CYBER_AGENT_BROWSER") for key in profile["env"])
    env = env_example("server.env.example")
    assert env["CYBER_AGENT_DAST_RUNTIME_PROFILE"] == "dast-local"
    assert env["CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE"] == ""


def test_browser_service_profile_name_carries_no_version(config):
    profiles = config["runtime_profiles"]
    services = {name for name, profile in profiles.items()
              if profile.get("env", {}).get("CYBER_AGENT_BROWSER_SERVICE") == "1"}
    assert services == SERVICE_PROFILES
    browser_worker = config["worker_profiles"]["pi-browser"]["runtime_profiles"]
    assert set(browser_worker) == SERVICE_PROFILES
    assert "DAST_BROWSER_V2_WORKER_IMAGE" not in env_example("dispatcher.env.example")


def _expand_env_defaults(value: str) -> str:
    return re.sub(r"\$\{[A-Z0-9_]+:-([^}]*)\}", r"\1", value)


def test_project_browser_records_through_the_explicit_gateway(config):
    runtime = config["runtime_profiles"]["dast-project-browser"]
    compose = yaml.safe_load((LOCAL / "compose.yaml").read_text())
    alias = compose["services"]["gateway-proxy"]["networks"]["ca-ua-egress"]["aliases"][0]
    assert runtime["network_mode"] == "ca-ua-egress"
    assert runtime["egress_proxy"] == {"url": f"http://{alias}:18080"}
    assert runtime["egress_policy"] == "target"
    # The proxy and CA variables come from the Dispatcher, never from profile env.
    assert not any("PROXY" in key or "CA_" in key or "CERT" in key for key in runtime["env"])
    assert runtime["env"]["CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX"] == "disabled"  # root Worker
    expanded_volumes = {
        _expand_env_defaults(src): spec
        for src, spec in runtime["options"]["volumes"].items()
    }
    assert expanded_volumes == {
        "/opt/cyber-agent/egress-proxy/ca.crt": {
            "bind": "/run/cyber-agent-proxy/ca.crt", "mode": "ro"
        }
    }


def test_browser_profile_is_the_only_recorded_profile(config):
    # One mechanism: the Dispatcher profile's egress_proxy. The Server has no switch.
    assert not any("EGRESS_PROXY" in key for key in env_example("server.env.example"))
    proxied = {name for name, p in config["runtime_profiles"].items() if p.get("egress_proxy")}
    assert proxied == SERVICE_PROFILES
    assert "dast-ua-transparent" not in config["runtime_profiles"]


def test_approvals_are_scene_scoped_not_worker_defaults(config):
    env = env_example("server.env.example")
    assert config["worker_profiles"]["pi-primary"]["approval_supported"] is True
    for scene, name in (("DAST", "dast"),):
        assert env[f"CYBER_AGENT_{scene}_APPROVAL_ENABLED"] == "true"
        assert env[f"CYBER_AGENT_{scene}_APPROVAL_PROFILE"] == name
        assert config["approval_profiles"][name]["timeout_seconds"] == 600
    assert all("approval_profile" not in p for p in config["runtime_profiles"].values())


def test_gateway_is_a_default_explicit_proxy():
    compose = yaml.safe_load((LOCAL / "compose.yaml").read_text())
    services = compose["services"]
    assert {name for name, service in services.items() if not service.get("profiles")} == {
        "mysql", "server", "dispatcher", "gateway-proxy"
    }
    assert set(services) == {"mysql", "server", "dispatcher", "gateway-proxy"}
    proxy = services["gateway-proxy"]
    assert proxy["build"] == {"context": "../images/egress-gateway", "dockerfile": "gateway.Dockerfile"}
    assert proxy["command"][:6] == ["--mode", "regular", "--listen-host", "0.0.0.0",
                                    "--listen-port", "18080"]
    assert "network_mode" not in proxy  # Same bridge as the Workers: source IP preserved.
    assert proxy["networks"] == {"ca-ua-egress": {"aliases": ["egress-gateway"]}}
    dispatcher_networks = services["dispatcher"]["networks"]
    assert "default" in dispatcher_networks and "ca-ua-egress" in dispatcher_networks
    assert proxy["cap_drop"] == ["ALL"] and not proxy.get("cap_add")
    network = compose["networks"]["ca-ua-egress"]
    assert network["name"] == "ca-ua-egress"
    assert network["ipam"]["config"] == [{"subnet": "172.30.247.0/24", "gateway": "172.30.247.1"}]
    assert not list((ROOT / "deploy/images/egress-gateway").rglob("*compose*.yaml"))
    dockerfile = (ROOT / "deploy/images/egress-gateway/gateway.Dockerfile").read_text()
    assert "iptables" not in dockerfile and "COPY" not in dockerfile


def test_gateway_identity_injection_is_wired_and_required(config):
    # Published identities reach targets only through gateway injection: the
    # Dispatcher resolves grants with this token and the gateway cannot start without it.
    assert config["gateway_identity_token"] == "${DISPATCHER_GATEWAY_IDENTITY_TOKEN}"
    proxy = yaml.safe_load((LOCAL / "compose.yaml").read_text())["services"]["gateway-proxy"]
    options = dict(item.split("=", 1) for item in proxy["command"] if "=" in item and not item.startswith("-"))
    assert options["identity_dispatcher_url"].startswith("${CA_GATEWAY_IDENTITY_DISPATCHER_URL:?")
    assert options["identity_token_file"] == "/run/gateway-identity/token"
    [token] = [item for item in proxy["volumes"] if isinstance(item, dict)]
    assert token["target"] == "/run/gateway-identity/token" and token["read_only"] is True
    assert token["bind"] == {"create_host_path": False}  # a missing file fails, never an empty mount
    assert "/deploy/local/gateway-identity.token" in (ROOT / ".gitignore").read_text().splitlines()


def test_required_dispatcher_variables_have_examples():
    raw = (LOCAL / "dispatcher.yaml").read_text()
    required = set(re.findall(r"\$\{([A-Z_]+)\}", raw))
    assert required <= env_example("dispatcher.env.example").keys()


def test_canonical_mount_and_no_duplicate_profile_snippets(config):
    compose = yaml.safe_load((LOCAL / "compose.yaml").read_text())
    assert "./dispatcher.yaml:/etc/agent-dispatcher/dispatcher.yaml:ro" in compose[
        "services"
    ]["dispatcher"]["volumes"]
    # Other real deployments have their own configuration; example fragments do not.
    snippets = [
        *ROOT.glob("examples/dispatcher*.yaml"),
        *ROOT.glob("deploy/images/egress-gateway/**/*profiles*.yaml"),
    ]
    for path in snippets:
        data = yaml.safe_load(path.read_text()) or {}
        duplicates = config["runtime_profiles"].keys() & data.get("runtime_profiles", {}).keys()
        assert not duplicates, f"duplicate runtime profiles in {path}: {duplicates}"
