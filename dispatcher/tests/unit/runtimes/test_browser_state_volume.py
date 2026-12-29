import io
import tarfile
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from dispatcher_contracts import RuntimeKind, RuntimeSpec
from docker.errors import NotFound

from agent_dispatcher.persistence import Database
from agent_dispatcher.runtimes.docker.runtime import (
    BROWSER_STATE_PATH,
    LABEL_ROOT,
    DockerRuntime,
)
from tests.unit.runtimes.test_runtimes import FakeDockerClient, docker_config


def fixture_runtime(enabled=True):
    config = docker_config()
    config.runtime_profiles["pentest"].options = {
        "browser_state_volume": enabled, "user": "1000:1000",
    }
    client = FakeDockerClient()
    volumes = {}
    client.volumes = MagicMock()

    def get(name):
        if name not in volumes:
            raise NotFound("not found")
        return volumes[name]

    def create(name, driver, labels):
        volume = MagicMock()
        volume.attrs = {"Labels": dict(labels), "Driver": driver, "Options": None}
        volumes[name] = volume
        return volume

    client.volumes.get.side_effect = get
    client.volumes.create.side_effect = create
    original_run = client.containers.run

    def run(image, command, **kwargs):
        if kwargs.get("entrypoint"):
            return b""
        return original_run(image, command, **kwargs)

    client.containers.run = MagicMock(side_effect=run)
    runtime = DockerRuntime(Database("sqlite:///:memory:"), config, client=client)
    return runtime, client, volumes


def spec(key="project-a"):
    return RuntimeSpec(kind=RuntimeKind.DOCKER, profile="pentest", environment_key=key)


@pytest.mark.parametrize("enabled", [False, None])
def test_default_does_not_access_volumes(enabled):
    runtime, client, _ = fixture_runtime(False)
    if enabled is None:
        runtime.config.runtime_profiles["pentest"].options.pop("browser_state_volume")
    runtime.ensure("cyber-agent", spec())
    client.volumes.get.assert_not_called()
    client.volumes.create.assert_not_called()
    options = client.containers.run.call_args.kwargs
    assert "browser_state_volume" not in options
    assert "mounts" not in options


def test_opt_in_mount_and_root_only_initialization():
    runtime, client, volumes = fixture_runtime()
    runtime.ensure("cyber-agent", spec())
    assert len(volumes) == 1
    helper, worker = client.containers.run.call_args_list
    assert helper.kwargs["user"] == "0:0"
    assert helper.kwargs["network_disabled"] is True
    assert helper.kwargs["read_only"] is True
    assert helper.kwargs["entrypoint"] == ["/bin/sh"]
    assert helper.args[1][-2:] == ["1000:1000", BROWSER_STATE_PATH]
    assert "-R" not in helper.args[1][1]
    assert "chmod 0700" in helper.args[1][1]
    mount = worker.kwargs["mounts"][0]
    assert mount["Target"] == BROWSER_STATE_PATH
    assert mount["Source"] == next(iter(volumes))
    assert mount["VolumeOptions"]["NoCopy"] is True
    assert "browser_state_volume" not in worker.kwargs
    assert runtime.config.runtime_profiles["pentest"].options["browser_state_volume"] is True


def test_restart_and_container_replacement_reuse_volume():
    runtime, client, volumes = fixture_runtime()
    first = runtime.ensure("cyber-agent", spec())
    name = next(iter(volumes))
    runtime.stop(first)
    assert runtime.ensure("cyber-agent", spec()).external_id == first.external_id
    runtime.destroy(first)
    # Simulate a dispatcher process restart sharing the database and daemon.
    restarted = DockerRuntime(runtime.database, runtime.config, client=client)
    second = restarted.ensure("cyber-agent", spec())
    assert second.external_id != first.external_id
    assert list(volumes) == [name]
    assert client.volumes.create.call_count == 1
    assert sum(bool(call.kwargs.get("entrypoint")) for call in client.containers.run.call_args_list) == 3
    assert client.containers.run.call_args.kwargs["mounts"][0]["Source"] == name


@pytest.mark.parametrize("dimension", ["deployment", "namespace", "client", "environment"])
def test_volume_names_isolate_every_owner_dimension(dimension):
    runtime, client, volumes = fixture_runtime()
    profile = runtime.config.runtime_profiles["pentest"]
    first = runtime._browser_volume("client-a", "logical-a", profile, profile.options)
    if dimension == "deployment":
        runtime.config.deployment_id = "different-deployment"
    if dimension == "namespace":
        runtime.config.namespace = "different-namespace"
    second = runtime._browser_volume(
        "client-b" if dimension == "client" else "client-a",
        "logical-b" if dimension == "environment" else "logical-a",
        profile, profile.options,
    )
    assert first != second
    assert len(volumes) == 2


@pytest.mark.parametrize("label", [
    "managed", "deployment-id", "namespace", "client-id",
    "environment-identity", "browser-state-volume",
])
def test_foreign_volume_is_rejected_before_worker_launch(label):
    runtime, client, volumes = fixture_runtime()
    handle = runtime.ensure("cyber-agent", spec())
    runtime.destroy(handle)
    next(iter(volumes.values())).attrs["Labels"][f"{LABEL_ROOT}.{label}"] = "foreign"
    client.containers.run.reset_mock()
    with pytest.raises(RuntimeError, match="owned elsewhere"):
        runtime.ensure("cyber-agent", spec())
    client.containers.run.assert_not_called()


@pytest.mark.parametrize("value", ["true", 1, {}, None])
def test_opt_in_requires_actual_boolean(value):
    runtime, client, _ = fixture_runtime(value)
    with pytest.raises(ValueError, match="boolean"):
        runtime.ensure("cyber-agent", spec())
    client.containers.run.assert_not_called()


def test_failed_initialization_never_launches_worker():
    runtime, client, volumes = fixture_runtime()
    client.containers.run.side_effect = RuntimeError("fixture init failed")
    with pytest.raises(RuntimeError, match="fixture init failed"):
        runtime.ensure("cyber-agent", spec())
    assert client.containers.run.call_count == 1
    assert client.containers.run.call_args.kwargs["entrypoint"] == ["/bin/sh"]
    assert len(volumes) == 1  # No automatic destructive recovery of persistent state.


def test_failed_initialization_is_retried_for_existing_volume():
    runtime, client, volumes = fixture_runtime()
    normal_run = client.containers.run.side_effect
    client.containers.run.side_effect = RuntimeError("fixture init failed")
    with pytest.raises(RuntimeError, match="fixture init failed"):
        runtime.ensure("cyber-agent", spec())
    assert len(volumes) == 1
    client.containers.run.reset_mock()
    client.containers.run.side_effect = normal_run
    runtime.ensure("cyber-agent", spec())
    assert client.volumes.create.call_count == 1
    helper, worker = client.containers.run.call_args_list
    assert helper.kwargs["entrypoint"] == ["/bin/sh"]
    assert "entrypoint" not in worker.kwargs


def test_volume_with_local_bind_options_is_rejected():
    runtime, client, volumes = fixture_runtime()
    runtime.ensure("cyber-agent", spec())
    next(iter(volumes.values())).attrs["Options"] = {"type": "none", "device": "/host"}
    client.containers.run.reset_mock()
    with pytest.raises(RuntimeError, match="plain local"):
        runtime.ensure("cyber-agent", spec())
    client.containers.run.assert_not_called()


def test_default_image_user_is_used():
    runtime, client, _ = fixture_runtime()
    runtime.config.runtime_profiles["pentest"].options.pop("user")
    client.images = MagicMock()
    client.images.get.return_value = SimpleNamespace(attrs={"Config": {"User": "kali"}})
    runtime.ensure("cyber-agent", spec())
    assert client.containers.run.call_args_list[0].args[1][-2] == "kali"


def test_opt_in_changes_replace_container_without_deleting_state():
    runtime, client, volumes = fixture_runtime(False)
    first = runtime.ensure("cyber-agent", spec())
    profile = runtime.config.runtime_profiles["pentest"]
    profile.options["browser_state_volume"] = True
    second = runtime.ensure("cyber-agent", spec())
    assert first.external_id != second.external_id
    profile.options["browser_state_volume"] = False
    third = runtime.ensure("cyber-agent", spec())
    assert second.external_id != third.external_id
    assert len(volumes) == 1
    assert "mounts" not in client.containers.run.call_args.kwargs


def test_non_private_archive_permissions_are_unchanged():
    root, payload = DockerRuntime._text_archive("/tmp/example/result.txt", "fixture")
    assert root == "/"
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        assert archive.getnames() == ["tmp/example/result.txt"]
        assert archive.getmember("tmp/example/result.txt").mode == 0o644


def test_existing_ancestor_mount_is_rejected():
    runtime, client, _ = fixture_runtime()
    runtime.config.runtime_profiles["pentest"].options["volumes"] = {"other": {"bind": "/home/kali"}}
    with pytest.raises(ValueError, match="conflicts"):
        runtime.ensure("cyber-agent", spec())
    client.volumes.create.assert_not_called()
