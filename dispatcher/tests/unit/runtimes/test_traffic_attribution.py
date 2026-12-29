"""The recording gateway's control file follows project containers and LLM keys."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from dispatcher_contracts import RuntimeKind, RuntimeSpec
from sqlalchemy import insert

from agent_dispatcher.persistence import Database, utcnow
from agent_dispatcher.persistence.tables import llm_keys
from agent_dispatcher.runtimes.docker import traffic
from agent_dispatcher.runtimes.docker.runtime import DockerRuntime
from tests.unit.runtimes.test_runtimes import (
    FakeContainer,
    FakeDockerClient,
    docker_config,
)

A = "proj_" + "a" * 32
B = "proj_" + "b" * 32


def networked(monkeypatch):
    """Running fake containers get a distinct egress-bridge address."""
    reload = FakeContainer.reload

    def with_address(self):
        reload(self)
        number = int(self.id.rsplit("-", 1)[1])
        address = f"172.30.247.{number + 1}" if self.state == "running" else ""
        self.attrs["NetworkSettings"] = {"Networks": {"ca-ua-egress": {"IPAddress": address}}}

    monkeypatch.setattr(FakeContainer, "reload", with_address)


def runtime(tmp_path, monkeypatch):
    networked(monkeypatch)
    config = docker_config()
    config.docker.traffic_control_file = str(tmp_path / "traffic" / "_control.json")
    database = Database("sqlite:///:memory:")
    now = utcnow()
    with database.transaction() as conn:
        for key, url in [("k1", "https://LLM.example.com/v1"), ("k2", "http://10.0.0.9:8000")]:
            conn.execute(insert(llm_keys).values(
                key_id=key, display_name=key, base_url=url, secret_ciphertext=b"x",
                encryption_key_id="v1", credential_fingerprint="f" * 64,
                concurrency_limit=1, created_at=now, updated_at=now,
            ))
    return DockerRuntime(database, config, client=FakeDockerClient())


def spec(key):
    return RuntimeSpec(kind=RuntimeKind.DOCKER, profile="pentest", environment_key=key)


def control(tmp_path):
    return json.loads((tmp_path / "traffic" / "_control.json").read_text())


def test_project_containers_are_published_and_withdrawn(tmp_path, monkeypatch):
    docker = runtime(tmp_path, monkeypatch)
    first = docker.ensure("cyber-agent", spec(f"cyber-agent/{A}"))
    second = docker.ensure("cyber-agent", spec(f"cyber-agent/{B}"))
    docker.ensure("cyber-agent", spec("cyber-agent/not/a-project"))
    assert control(tmp_path) == {
        "ip_to_project": {"172.30.247.2": A, "172.30.247.3": B},
        "ignore_hosts": ["10.0.0.9", "llm.example.com"],
    }
    docker.stop(first)
    assert control(tmp_path)["ip_to_project"] == {"172.30.247.3": B}
    docker.ensure("cyber-agent", spec(f"cyber-agent/{A}"))  # Restarted: published again.
    assert control(tmp_path)["ip_to_project"] == {"172.30.247.2": A, "172.30.247.3": B}
    docker.destroy(second)
    assert control(tmp_path)["ip_to_project"] == {"172.30.247.2": A}


def test_publishing_never_fails_a_run(tmp_path, monkeypatch):
    docker = runtime(tmp_path, monkeypatch)
    (tmp_path / "traffic").write_text("a file where the directory should be")
    environment = docker.ensure("cyber-agent", spec(f"cyber-agent/{A}"))
    assert environment.state == "active"


def test_container_removed_mid_list_is_a_retryable_race(tmp_path, monkeypatch):
    docker = runtime(tmp_path, monkeypatch)
    docker.ensure("cyber-agent", spec(f"cyber-agent/{A}"))
    real_list = docker.client.containers.list
    calls = {"n": 0}

    def racing_list(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            from docker.errors import NotFound

            raise NotFound("404 Client Error: container vanished mid-list")
        return real_list(*args, **kwargs)

    monkeypatch.setattr(docker.client.containers, "list", racing_list)
    docker._publish_traffic()
    assert calls["n"] == 2
    assert control(tmp_path)["ip_to_project"] == {"172.30.247.2": A}


def test_disabled_without_a_control_file(tmp_path, monkeypatch):
    docker = runtime(tmp_path, monkeypatch)
    docker.config.docker.traffic_control_file = None
    docker.ensure("cyber-agent", spec(f"cyber-agent/{A}"))
    assert not (tmp_path / "traffic").exists()


@pytest.mark.parametrize("damage", ["missing", "invalid", "invalid_mapping"])
def test_control_file_is_rebuilt_from_all_live_project_labels(tmp_path, monkeypatch, damage):
    docker = runtime(tmp_path, monkeypatch)
    for project in (A, B):
        docker.ensure("cyber-agent", spec(f"cyber-agent/{project}"))
    path = tmp_path / "traffic" / "_control.json"
    if damage == "missing":
        path.unlink()
    elif damage == "invalid_mapping":
        path.write_text(json.dumps({"ip_to_project": []}))
    else:
        path.write_text("{not valid json")
    docker._publish_traffic()
    assert control(tmp_path)["ip_to_project"] == {"172.30.247.2": A, "172.30.247.3": B}


def test_delayed_publisher_cannot_erase_a_newly_started_project(tmp_path, monkeypatch):
    docker = runtime(tmp_path, monkeypatch)
    docker.ensure("cyber-agent", spec(f"cyber-agent/{A}"))
    waiting, release = threading.Event(), threading.Event()

    class DelayedPublicationLock:
        def __init__(self):
            self.lock = threading.Lock()

        def __enter__(self):
            if threading.current_thread().name.startswith("delayed-publisher"):
                waiting.set()
                assert release.wait(5)
            self.lock.acquire()

        def __exit__(self, *args):
            self.lock.release()

    monkeypatch.setattr(traffic, "_lock", DelayedPublicationLock())
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="delayed-publisher") as pool:
        pending = pool.submit(docker._publish_traffic)
        try:
            assert waiting.wait(5)
            docker.ensure("cyber-agent", spec(f"cyber-agent/{B}"))
        finally:
            release.set()
        pending.result(timeout=5)
    assert control(tmp_path)["ip_to_project"] == {"172.30.247.2": A, "172.30.247.3": B}


def test_environment_keys_name_projects():
    assert traffic.project_of(f"cyber-agent/{A}") == A
    assert traffic.project_of("cyber-agent/") is None
    assert traffic.project_of("cyber-agent/a/b") is None
    assert traffic.project_of(A) is None
