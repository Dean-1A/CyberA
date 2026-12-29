"""A profile with egress_proxy gets the full proxy + CA environment; others do not."""

import pytest
from dispatcher_contracts import ArchiveWorkspaceSpec, RuntimeKind, RuntimeSpec
from sqlalchemy import insert

from agent_dispatcher.config import EgressProxyConfig, RuntimeProfileConfig
from agent_dispatcher.persistence import Database, utcnow
from agent_dispatcher.persistence.tables import llm_keys
from agent_dispatcher.runtimes.docker.runtime import DockerRuntime
from tests.unit.runtimes.test_runtimes import (
    FakeContainers,
    FakeDockerClient,
    docker_config,
)

GATEWAY = "http://egress-gateway:18080"


def runtime(monkeypatch, proxy):
    created = []
    run = FakeContainers.run

    def capture(self, image, command, **kwargs):
        created.append(kwargs)
        return run(self, image, command, **kwargs)

    monkeypatch.setattr(FakeContainers, "run", capture)
    config = docker_config()
    config.runtime_public_url = "http://host.docker.internal:8090"
    profile = config.runtime_profiles["pentest"]
    profile.egress_policy = "target"
    profile.env = {"KEEP": "1"}
    profile.egress_proxy = proxy
    database = Database("sqlite:///:memory:")
    with database.transaction() as conn:
        now = utcnow()
        conn.execute(insert(llm_keys).values(
            key_id="k1", display_name="k1", base_url="https://LLM.example.com/v1",
            secret_ciphertext=b"x", encryption_key_id="v1", credential_fingerprint="f" * 64,
            concurrency_limit=1, created_at=now, updated_at=now,
        ))
    return DockerRuntime(database, config, client=FakeDockerClient()), created


def spec():
    return RuntimeSpec(
        kind=RuntimeKind.DOCKER, profile="pentest", environment_key="cyber-agent/proj_x",
        workspace=ArchiveWorkspaceSpec(
            identity="materials", source_url="http://cyber-server:8080/materials/t.tar.gz"),
    )


def test_proxy_profile_injects_the_full_egress_variable_set(monkeypatch):
    proxy = EgressProxyConfig(url=GATEWAY, no_proxy=["Internal.Example"])
    docker, created = runtime(monkeypatch, proxy)
    docker.ensure("cyber-agent", spec())
    env = created[0]["environment"]
    direct = ("localhost,127.0.0.1,::1,host.docker.internal,server.test,"
              "cyber-server,llm.example.com,internal.example")
    assert env == {
        "KEEP": "1",
        "HTTP_PROXY": GATEWAY, "HTTPS_PROXY": GATEWAY, "ALL_PROXY": GATEWAY,
        "http_proxy": GATEWAY, "https_proxy": GATEWAY, "all_proxy": GATEWAY,
        "NODE_USE_ENV_PROXY": "1",
        "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
        "REQUESTS_CA_BUNDLE": "/etc/ssl/certs/ca-certificates.crt",
        "CURL_CA_BUNDLE": "/etc/ssl/certs/ca-certificates.crt",
        "GIT_SSL_CAINFO": "/etc/ssl/certs/ca-certificates.crt",
        "NODE_EXTRA_CA_CERTS": "/run/cyber-agent-proxy/ca.crt",
        "NO_PROXY": direct, "no_proxy": direct,
    }


def test_profile_without_proxy_keeps_its_env_only(monkeypatch):
    docker, created = runtime(monkeypatch, None)
    docker.ensure("cyber-agent", spec())
    assert created[0]["environment"] == {"KEEP": "1"}


@pytest.mark.parametrize("change, message", [
    ({"env": {"HTTPS_PROXY": "http://other:1"}}, "egress_proxy owns these env names: HTTPS_PROXY"),
    ({"egress_policy": "restricted"}, "egress_proxy requires egress_policy: target"),
])
def test_proxy_profile_rejects_conflicts(change, message):
    with pytest.raises(ValueError, match=message):
        RuntimeProfileConfig(**{"backend": RuntimeKind.DOCKER, "image": "w",
                                 "egress_policy": "target", "egress_proxy": {"url": GATEWAY},
                                 **change})


@pytest.mark.parametrize("url", ["https://gw:1", "http://gw", "http://u:p@gw:1", "socks5://gw:1"])
def test_proxy_url_is_plain_http_host_port(url):
    with pytest.raises(ValueError):
        EgressProxyConfig(url=url)
