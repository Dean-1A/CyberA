from __future__ import annotations

import logging
from unittest.mock import MagicMock

import pytest
from dispatcher_contracts import (
    ArchiveWorkspaceSpec,
    EnvironmentState,
    RuntimeKind,
    RuntimeSpec,
)
from docker.errors import APIError, NotFound
from sqlalchemy import update

from agent_dispatcher.persistence import Database, environments
from agent_dispatcher.runtimes.docker.runtime import (
    BROWSER_STATE_PATH,
    LABEL_BROWSER_STATE,
    LABEL_CLIENT,
    LABEL_DEPLOYMENT,
    LABEL_IDENTITY,
    LABEL_MANAGED,
    LABEL_NAMESPACE,
    LABEL_SPEC_HASH,
    DockerRuntime,
)
from tests.unit.runtimes.test_runtimes import (
    FakeContainer,
    FakeDockerClient,
    docker_config,
)


class FakeVolume:
    def __init__(
        self,
        manager: FakeVolumes,
        name: str,
        labels: dict[str, str],
        *,
        driver: str = "local",
        options: dict[str, str] | None = None,
        remove_error: Exception | None = None,
    ) -> None:
        self.manager = manager
        self.name = name
        self.labels = dict(labels)
        self.driver = driver
        self.options = options
        self.remove_error = remove_error
        self.remove_calls = 0
        self.attrs: dict = {
            "Name": self.name,
            "Labels": dict(self.labels),
            "Driver": self.driver,
            "Options": self.options,
        }

    def reload(self) -> None:
        if self.name not in self.manager.items:
            raise NotFound(f"volume {self.name} not found")
        self.attrs = {
            "Name": self.name,
            "Labels": dict(self.labels),
            "Driver": self.driver,
            "Options": self.options,
        }

    def remove(self, force: bool = False) -> None:
        self.remove_calls += 1
        if self.remove_error is not None:
            raise self.remove_error
        if self.name not in self.manager.items:
            raise NotFound(f"volume {self.name} not found")
        self.manager.events.append(("remove_volume", self.name))
        self.manager.items.pop(self.name, None)


class FakeVolumes:
    def __init__(self, events: list[tuple[str, str]]) -> None:
        self.items: dict[str, FakeVolume] = {}
        self.events = events

    def get(self, name: str) -> FakeVolume:
        if name not in self.items:
            raise NotFound(f"volume {name} not found")
        return self.items[name]

    def create(
        self,
        name: str,
        *,
        driver: str = "local",
        labels: dict[str, str] | None = None,
    ) -> FakeVolume:
        volume = FakeVolume(self, name, labels or {}, driver=driver)
        self.items[name] = volume
        return volume

    def add(self, volume: FakeVolume) -> FakeVolume:
        self.items[volume.name] = volume
        volume.reload()
        return volume

    def list(self, filters: dict | None = None) -> list[FakeVolume]:
        values = list(self.items.values())
        for expected in (filters or {}).get("label", []):
            key, value = expected.split("=", 1)
            values = [item for item in values if item.labels.get(key) == value]
        return values


class TrackingDockerClient(FakeDockerClient):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[tuple[str, str]] = []
        self.volumes = FakeVolumes(self.events)
        original_run = self.containers.run

        def run(image, command, **kwargs):
            if kwargs.get("entrypoint"):
                return b""
            container = original_run(image, command, **kwargs)
            original_remove = container.remove

            def tracked_remove(force=True):
                self.events.append(("remove_container", container.id))
                original_remove(force=force)

            container.remove = tracked_remove
            return container

        self.containers.run = MagicMock(side_effect=run)


def make_runtime(*, enabled: bool = True, namespace: str = "default"):
    config = docker_config()
    config.namespace = namespace
    config.runtime_profiles["pentest"].options = {
        "browser_state_volume": enabled,
        "user": "1000:1000",
    }
    client = TrackingDockerClient()
    database = Database("sqlite:///:memory:")
    runtime = DockerRuntime(database, config, client=client)
    return runtime, client, database


def make_spec(
    key: str = "project-a",
    *,
    profile: str = "pentest",
    workspace: ArchiveWorkspaceSpec | None = None,
) -> RuntimeSpec:
    return RuntimeSpec(
        kind=RuntimeKind.DOCKER,
        profile=profile,
        environment_key=key,
        workspace=workspace,
    )


def test_container_recreate_on_spec_change_preserves_browser_volume() -> None:
    runtime, client, database = make_runtime()
    try:
        first = runtime.ensure("cyber-agent", make_spec("project-a"))
        assert len(client.volumes.items) == 1
        volume_name = next(iter(client.volumes.items))

        # Trigger a spec-hash change in ManagedExecutionRuntime.ensure().
        updated_spec = make_spec(
            "project-a",
            workspace=ArchiveWorkspaceSpec(
                identity="ws-rev-2",
                source_url="https://example.test/archive.tar.gz",
                revision="rev-2",
            ),
        )
        second = runtime.ensure("cyber-agent", updated_spec)

        assert second.id == first.id
        assert second.external_id != first.external_id
        assert list(client.volumes.items) == [volume_name]
        assert ("remove_container", first.external_id) in client.events
        assert ("remove_volume", volume_name) not in client.events
        assert client.volumes.items[volume_name].remove_calls == 0

        # Also test _ensure_external container recreate when container spec label drifts.
        container = client.containers.items[second.external_id]
        container.labels[LABEL_SPEC_HASH] = "drifted-spec-hash"
        container.reload()
        third = runtime.ensure("cyber-agent", updated_spec)

        assert third.external_id != second.external_id
        assert list(client.volumes.items) == [volume_name]
        assert client.volumes.items[volume_name].remove_calls == 0
        mount = client.containers.run.call_args.kwargs["mounts"][0]
        assert mount["Target"] == BROWSER_STATE_PATH
        assert mount["Source"] == volume_name
    finally:
        database.close()


def test_stop_external_preserves_browser_volume() -> None:
    runtime, client, database = make_runtime()
    try:
        handle = runtime.ensure("cyber-agent", make_spec("project-stop"))
        volume_name = next(iter(client.volumes.items))

        runtime._stop_external(handle.external_id)

        assert client.containers.items[handle.external_id].state == "exited"
        assert volume_name in client.volumes.items
        assert client.volumes.items[volume_name].remove_calls == 0

        # Full stop() also preserves the volume.
        runtime.stop(handle)
        assert runtime.get(handle.id).state == EnvironmentState.STOPPED
        assert volume_name in client.volumes.items
        assert client.volumes.items[volume_name].remove_calls == 0
    finally:
        database.close()


def test_permanent_destruction_removes_container_then_owned_browser_volume() -> None:
    runtime, client, database = make_runtime()
    try:
        handle = runtime.ensure("cyber-agent", make_spec("project-destroy"))
        volume_name = next(iter(client.volumes.items))
        assert handle.external_id in client.containers.items

        runtime.destroy(handle)

        assert handle.external_id not in client.containers.items
        assert volume_name not in client.volumes.items
        assert runtime.get(handle.id).state == EnvironmentState.DESTROYED
        assert client.events == [
            ("remove_container", handle.external_id),
            ("remove_volume", volume_name),
        ]
    finally:
        database.close()


def test_permanent_destruction_reclaims_volume_when_container_already_gone() -> None:
    runtime, client, database = make_runtime(namespace="tenant-a")
    try:
        handle = runtime.ensure("cyber-agent", make_spec("project-gone"))
        volume_name = next(iter(client.volumes.items))

        # Simulate container removed externally before destroy() is invoked.
        client.containers.items.pop(handle.external_id)
        assert handle.external_id not in client.containers.items
        assert volume_name in client.volumes.items

        runtime.destroy(handle)

        assert volume_name not in client.volumes.items
        assert runtime.get(handle.id).state == EnvironmentState.DESTROYED
        assert client.events == [("remove_volume", volume_name)]
    finally:
        database.close()


def test_permanent_destruction_ignores_missing_volume_and_warns_on_api_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    runtime, client, database = make_runtime()
    try:
        # Missing volume (already gone externally) is ignored cleanly.
        first = runtime.ensure("cyber-agent", make_spec("project-missing-vol"))
        first_vol = next(iter(client.volumes.items))
        client.volumes.items.pop(first_vol)
        runtime.destroy(first)
        assert runtime.get(first.id).state == EnvironmentState.DESTROYED

        # APIError (e.g., 409 Conflict volume still in use) logs warning and completes.
        second = runtime.ensure("cyber-agent", make_spec("project-busy-vol"))
        second_vol = next(iter(client.volumes.items))
        client.volumes.items[second_vol].remove_error = APIError("volume is in use")
        with caplog.at_level(logging.WARNING):
            runtime.destroy(second)
        assert second.external_id not in client.containers.items
        assert runtime.get(second.id).state == EnvironmentState.DESTROYED
        assert "failed to remove browser state volume" in caplog.text
    finally:
        database.close()


@pytest.mark.parametrize(
    ("mutated_label", "mutated_value"),
    [
        (LABEL_MANAGED, "false"),
        (LABEL_MANAGED, None),
        (LABEL_DEPLOYMENT, "other-deployment"),
        (LABEL_DEPLOYMENT, None),
        (LABEL_NAMESPACE, "other-namespace"),
        (LABEL_BROWSER_STATE, "false"),
        (LABEL_BROWSER_STATE, None),
        (LABEL_CLIENT, "other-client"),
        (LABEL_IDENTITY, "other-identity"),
    ],
)
def test_ownership_verification_refuses_to_remove_unowned_volume(
    mutated_label: str,
    mutated_value: str | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    runtime, client, database = make_runtime()
    try:
        handle = runtime.ensure("cyber-agent", make_spec("project-ownership"))
        volume_name = next(iter(client.volumes.items))
        volume = client.volumes.items[volume_name]
        if mutated_value is None:
            volume.labels.pop(mutated_label, None)
        else:
            volume.labels[mutated_label] = mutated_value
        volume.reload()

        with caplog.at_level(logging.WARNING):
            runtime.destroy(handle)

        assert handle.external_id not in client.containers.items
        assert volume_name in client.volumes.items
        assert volume.remove_calls == 0
        assert "refusing to remove unowned browser state volume" in caplog.text
    finally:
        database.close()


def test_cleanup_orphans_reclaims_orphan_volumes_only_when_destroy_true() -> None:
    runtime, client, database = make_runtime()
    try:
        # Active environment (must keep its volume).
        active = runtime.ensure("cyber-agent", make_spec("project-active"))
        active_vol = client.containers.items[active.external_id].labels[
            LABEL_BROWSER_STATE
        ]

        # Stopped environment (must keep its volume).
        stopped = runtime.ensure("cyber-agent", make_spec("project-stopped"))
        stopped_vol = client.containers.items[stopped.external_id].labels[
            LABEL_BROWSER_STATE
        ]
        runtime.stop(stopped)

        # Destroyed DB environment whose volume lingered (must be reclaimed on destroy=True).
        destroyed = runtime.ensure("cyber-agent", make_spec("project-destroyed"))
        destroyed_vol_name = client.containers.items[destroyed.external_id].labels[
            LABEL_BROWSER_STATE
        ]
        destroyed_labels = dict(client.volumes.items[destroyed_vol_name].labels)
        runtime.destroy(destroyed)
        # Re-add lingering volume as if previous removal failed with transient error.
        client.volumes.add(
            FakeVolume(client.volumes, destroyed_vol_name, destroyed_labels)
        )

        # Completely orphaned volume (no DB row, no container).
        orphan_identity = runtime.external_identity("cyber-agent", "project-orphan")
        orphan_vol_name = runtime._browser_volume_name("cyber-agent", orphan_identity)
        orphan_labels = runtime._browser_volume_labels("cyber-agent", orphan_identity)
        client.volumes.add(FakeVolume(client.volumes, orphan_vol_name, orphan_labels))

        # Orphaned container paired with its own orphaned volume.
        orphan_ctr_identity = runtime.external_identity(
            "cyber-agent", "project-orphan-ctr"
        )
        orphan_ctr_vol_name = runtime._browser_volume_name(
            "cyber-agent", orphan_ctr_identity
        )
        orphan_ctr_vol_labels = runtime._browser_volume_labels(
            "cyber-agent", orphan_ctr_identity
        )
        client.volumes.add(
            FakeVolume(client.volumes, orphan_ctr_vol_name, orphan_ctr_vol_labels)
        )
        orphan_container = FakeContainer(
            client.containers,
            "orphan-container-1",
            orphan_ctr_identity,
            {
                LABEL_MANAGED: "true",
                LABEL_DEPLOYMENT: runtime.config.deployment_id,
                LABEL_NAMESPACE: runtime.config.namespace,
                LABEL_CLIENT: "cyber-agent",
                LABEL_IDENTITY: orphan_ctr_identity,
                LABEL_BROWSER_STATE: orphan_ctr_vol_name,
            },
        )
        client.containers.items[orphan_container.id] = orphan_container

        # Foreign volumes that MUST NEVER be touched:
        # 1. Different deployment
        foreign_deployment = FakeVolume(
            client.volumes,
            "agent-browser-foreign-deployment",
            {
                **orphan_labels,
                LABEL_DEPLOYMENT: "other-deployment",
            },
        )
        client.volumes.add(foreign_deployment)
        # 2. Different namespace on same deployment
        foreign_namespace = FakeVolume(
            client.volumes,
            "agent-browser-foreign-namespace",
            {
                **orphan_labels,
                LABEL_NAMESPACE: "other-namespace",
            },
        )
        client.volumes.add(foreign_namespace)
        # 3. Unmanaged volume
        unmanaged = FakeVolume(
            client.volumes,
            "user-volume",
            {LABEL_DEPLOYMENT: runtime.config.deployment_id},
        )
        client.volumes.add(unmanaged)

        # destroy=False: stops orphan container, preserves ALL volumes!
        stopped_orphans = runtime.cleanup_orphans(destroy=False)
        assert stopped_orphans == ["orphan-container-1"]
        assert client.containers.items["orphan-container-1"].state == "exited"
        for name in (
            active_vol,
            stopped_vol,
            destroyed_vol_name,
            orphan_vol_name,
            orphan_ctr_vol_name,
            foreign_deployment.name,
            foreign_namespace.name,
            unmanaged.name,
        ):
            assert name in client.volumes.items

        # destroy=True: removes orphan container and all owned orphaned volumes,
        # while preserving active, stopped, and foreign volumes.
        reclaimed = runtime.cleanup_orphans(destroy=True)
        assert "orphan-container-1" in reclaimed
        assert destroyed_vol_name in reclaimed
        assert orphan_vol_name in reclaimed
        assert orphan_ctr_vol_name in reclaimed
        assert active_vol not in reclaimed
        assert stopped_vol not in reclaimed
        assert foreign_deployment.name not in reclaimed
        assert foreign_namespace.name not in reclaimed
        assert unmanaged.name not in reclaimed

        assert "orphan-container-1" not in client.containers.items
        assert destroyed_vol_name not in client.volumes.items
        assert orphan_vol_name not in client.volumes.items
        assert orphan_ctr_vol_name not in client.volumes.items

        assert active_vol in client.volumes.items
        assert stopped_vol in client.volumes.items
        assert foreign_deployment.name in client.volumes.items
        assert foreign_namespace.name in client.volumes.items
        assert unmanaged.name in client.volumes.items
    finally:
        database.close()


def test_cleanup_orphans_preserves_volume_mounted_by_known_container() -> None:
    runtime, client, database = make_runtime()
    try:
        handle = runtime.ensure("cyber-agent", make_spec("project-mounted"))
        volume_name = client.containers.items[handle.external_id].labels[
            LABEL_BROWSER_STATE
        ]
        # Even if DB state were marked destroyed while container is still known/present,
        # cleanup_orphans must not remove a volume attached to a surviving known container.
        with database.transaction() as conn:
            conn.execute(
                update(environments)
                .where(environments.c.id == handle.id)
                .values(state=EnvironmentState.DESTROYED.value)
            )
        reclaimed = runtime.cleanup_orphans(destroy=True)
        assert reclaimed == []
        assert volume_name in client.volumes.items
    finally:
        database.close()
