from __future__ import annotations

import io
import tarfile
from types import SimpleNamespace

from dispatcher_contracts import RuntimeKind, RuntimeSpec
from pydantic import SecretStr

from agent_dispatcher.config import (
    CallbackConfig,
    ClientConfig,
    DispatcherConfig,
    DockerBackendConfig,
    RuntimeProfileConfig,
    WorkerProfileConfig,
)
from agent_dispatcher.persistence import Database
from agent_dispatcher.runtimes.docker import (
    LABEL_DEPLOYMENT,
    LABEL_MANAGED,
    DockerProcess,
    DockerRuntime,
)
from agent_dispatcher.runtimes.docker.runtime import LABEL_NAMESPACE


class FakeContainer:
    def __init__(self, manager, container_id, name, labels, state="running") -> None:
        self.manager = manager
        self.id = container_id
        self.name = name
        self.labels = labels
        self.state = state
        self.files = {}
        self.attrs = {}
        self.client = SimpleNamespace(api=SimpleNamespace())
        self.reload()

    def reload(self):
        self.attrs = {
            "State": {"Status": self.state},
            "Config": {"Labels": self.labels},
        }

    def start(self):
        self.state = "running"
        self.reload()

    def stop(self, timeout=1):
        self.state = "exited"
        self.reload()

    def remove(self, force=True):
        self.state = "removed"
        self.manager.items.pop(self.id, None)

    def put_archive(self, path, payload):
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r") as archive:
            for member in archive.getmembers():
                if member.isfile():
                    stream = archive.extractfile(member)
                    self.files[f"/{member.name}"] = (
                        stream.read().decode() if stream else ""
                    )
        return True

    def exec_run(self, command, **kwargs):
        shell = command[-1] if isinstance(command, list) else str(command)
        if "cat " in shell:
            path = shell.split("cat ", 1)[1].split(" ", 1)[0].split(";", 1)[0]
            return SimpleNamespace(
                exit_code=0, output=self.files.get(path, "").encode()
            )
        return SimpleNamespace(exit_code=0, output=b"")


class FakeContainers:
    def __init__(self) -> None:
        self.items = {}
        self.counter = 0

    def run(self, image, command, **kwargs):
        self.counter += 1
        container = FakeContainer(
            self,
            f"container-{self.counter}",
            kwargs["name"],
            kwargs["labels"],
        )
        self.items[container.id] = container
        return container

    def get(self, container_id):
        if container_id not in self.items:
            from docker.errors import NotFound

            raise NotFound("not found")
        return self.items[container_id]

    def list(self, all=True, filters=None):
        values = list(self.items.values())
        for expected in (filters or {}).get("label", []):
            key, value = expected.split("=", 1)
            values = [item for item in values if item.labels.get(key) == value]
        return values


class FakeDockerClient:
    def __init__(self) -> None:
        self.containers = FakeContainers()

    def close(self):
        return None


def docker_config() -> DispatcherConfig:
    return DispatcherConfig(
        database_url="sqlite:///:memory:",
        deployment_id="cvm-test",
        docker=DockerBackendConfig(),
        clients={
            "cyber-agent": ClientConfig(
                token=SecretStr("secret"),
                callbacks={
                    "local": CallbackConfig(
                        base_url="http://server.test/callback",
                        token=SecretStr("callback"),
                    )
                },
            )
        },
        runtime_profiles={
            "pentest": RuntimeProfileConfig(
                backend=RuntimeKind.DOCKER,
                image="dast-worker:test",
                network_mode="bridge",
                capabilities=["NET_ADMIN"],
            )
        },
        worker_profiles={
            "pi": WorkerProfileConfig(
                driver="pi",
                runtime_profiles=["pentest"],
                env={},
            )
        },
    )


def test_runtime_process_output_is_drained_once() -> None:
    container = SimpleNamespace(id="container-1", client=SimpleNamespace(api=None))
    docker = DockerProcess(
        container,
        ["true"],
        {},
        "/tmp",
        timeout_seconds=None,
        idle_timeout_seconds=None,
    )
    docker._ingest(b"docker-out", docker.stdout)
    docker._ingest(b"docker-err", docker.stderr)
    assert docker.drain_output() == ("docker-out", "docker-err")
    assert docker.drain_output() == ("", "")


def test_docker_environment_lifecycle() -> None:
    docker_db = Database("sqlite:///:memory:")
    docker_client = FakeDockerClient()
    docker = DockerRuntime(docker_db, docker_config(), client=docker_client)
    docker_spec = RuntimeSpec(
        kind=RuntimeKind.DOCKER,
        profile="pentest",
        environment_key="cyber-agent/project-1",
    )
    docker_first = docker.ensure("cyber-agent", docker_spec)
    docker_second = docker.ensure("cyber-agent", docker_spec)
    assert docker_first.id == docker_second.id
    docker.write_text(docker_first, "/tmp/value", "hello")
    assert docker.read_text(docker_first, "/tmp/value") == "hello"
    docker.stop(docker_first)
    assert docker.ensure("cyber-agent", docker_spec).id == docker_first.id
    docker.destroy(docker_first)
    assert docker.get(docker_first.id).state.value == "destroyed"
    docker_db.close()


def test_docker_orphan_cleanup_requires_ownership_labels() -> None:
    database = Database("sqlite:///:memory:")
    config = docker_config()
    client = FakeDockerClient()
    owned = FakeContainer(
        client.containers,
        "orphan-owned",
        "owned",
        {
            LABEL_MANAGED: "true",
            LABEL_DEPLOYMENT: config.deployment_id,
            LABEL_NAMESPACE: config.namespace,
        },
    )
    foreign = FakeContainer(
        client.containers,
        "orphan-foreign",
        "foreign",
        {LABEL_MANAGED: "true", LABEL_DEPLOYMENT: "someone-else"},
    )
    client.containers.items[owned.id] = owned
    client.containers.items[foreign.id] = foreign
    runtime = DockerRuntime(database, config, client=client)
    assert runtime.cleanup_orphans() == ["orphan-owned"]
    assert foreign.id in client.containers.items
    database.close()
