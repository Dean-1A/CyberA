from __future__ import annotations

import hashlib
import io
import json
import logging
import re
import shlex
import tarfile
import threading
import time
from copy import copy
from datetime import datetime, timezone
from pathlib import PurePosixPath

from dispatcher_contracts import (
    RuntimeSpec,
    canonical_sha256,
)
from sqlalchemy import select

from agent_dispatcher.config import DispatcherConfig, RuntimeProfileConfig
from agent_dispatcher.persistence import Database, environments
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runtimes.base import EnvironmentHandle, RuntimeProcess
from agent_dispatcher.runtimes.docker import egress, traffic
from agent_dispatcher.runtimes.docker.process import DockerProcess
from agent_dispatcher.runtimes.managed import (
    ExternalEnvironment,
    ManagedExecutionRuntime,
)
from agent_dispatcher.runtimes.workspace import (
    WORKSPACE_INIT,
    WORKSPACE_MARKER,
    workspace_fetch_command,
)

LOG = logging.getLogger(__name__)
LABEL_ROOT = "io.cyberagent.agent-dispatcher"
LABEL_MANAGED = f"{LABEL_ROOT}.managed"
LABEL_DEPLOYMENT = f"{LABEL_ROOT}.deployment-id"
LABEL_NAMESPACE = f"{LABEL_ROOT}.namespace"
LABEL_CLIENT = f"{LABEL_ROOT}.client-id"
LABEL_IDENTITY = f"{LABEL_ROOT}.environment-identity"
LABEL_SPEC_HASH = f"{LABEL_ROOT}.runtime-spec-sha256"
LABEL_BROWSER_STATE = f"{LABEL_ROOT}.browser-state-volume"
BROWSER_STATE_PATH = "/home/kali/.cyberagent-browser"

_READ_WORK_ARTIFACT = """import os, stat, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
target = (root / sys.argv[2]).resolve()
if not target.is_relative_to(root):
    sys.exit(2)
fd = os.open(target, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
with os.fdopen(fd, 'rb') as source:
    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
        sys.exit(2)
    content = source.read(4 * 1024 * 1024 + 1)
if not 0 < len(content) <= 4 * 1024 * 1024:
    sys.exit(2)
sys.stdout.buffer.write(content)
"""


class DockerRuntime(ManagedExecutionRuntime):
    def __init__(
        self,
        database: Database,
        config: DispatcherConfig,
        *,
        client=None,
    ) -> None:
        super().__init__(database, config)
        if client is None:
            import docker

            options = config.docker
            kwargs = {}
            if options and options.base_url:
                kwargs["base_url"] = options.base_url
            if options and options.api_version:
                kwargs["version"] = options.api_version
            client = docker.DockerClient(**kwargs) if kwargs else docker.from_env()
        self.client = client
        self._recreating = threading.local()

    def close(self) -> None:
        self.client.close()

    def write_text(self, environment: EnvironmentHandle, path: str, content: str) -> None:
        container = self._container(environment.external_id)
        archive_path, payload = self._text_archive(path, content)
        if not container.put_archive(archive_path, payload):
            raise RuntimeError(f"failed to write {path} into Docker environment")
        # Docker creates missing paths as root; restore worker ownership.
        # Existing ancestor metadata must not be included in the archive.
        user = (container.attrs.get("Config", {}).get("User") or "").strip()
        if user and user.split(":", 1)[0] not in {"root", "0"}:
            parent = PurePosixPath(path).parent
            # Repair only the file's containing subtree. Recursing from the
            # shared workspace root makes every write rescan all prior runs.
            target = parent
            if target in {
                PurePosixPath(p)
                for p in ("/", "/tmp", "/home", "/opt", "/tmp/agent-dispatcher")
            }:
                target = PurePosixPath(path)
            # Docker accepts either a user name/uid or an explicit user:group.
            # A bare user changes only the owner; its group need not share its name.
            result = container.exec_run(
                ["chown", "-R", "--", user, str(target)], user="root"
            )
            if result.exit_code != 0:
                raise RuntimeError("failed to restore Docker worker file ownership")

    def read_text(self, environment: EnvironmentHandle, path: str) -> str | None:
        result = self._container(environment.external_id).exec_run(
            ["sh", "-lc", f"if [ -f {shlex.quote(path)} ]; then cat {shlex.quote(path)}; fi"]
        )
        if result.exit_code != 0:
            raise RuntimeError(f"failed to read {path} from Docker environment")
        output = result.output.decode(errors="replace") if isinstance(result.output, bytes) else str(result.output or "")
        return output or None

    def read_resume_session(self, environment, path):
        """Inspect the pinned container and archive a bounded regular file, even stopped."""
        from docker.errors import NotFound

        from agent_dispatcher.runs.resume import MAX_SESSION_BYTES, ResumeCheckError

        with self.database.connection() as conn:
            owner = conn.execute(select(environments).where(
                environments.c.id == environment.id,
                environments.c.namespace == self.config.namespace,
                environments.c.deployment_id == self.config.deployment_id,
                environments.c.runtime_kind == "docker",
            )).mappings().one_or_none()
        if owner is None or owner["external_id"] != environment.external_id:
            raise ResumeCheckError("session_environment_mismatch")
        # Isolate the inspection timeout without changing the daemon's shared client.
        # Shallow copies reuse transport adapters/TLS settings; do not close them here.
        client = copy(self.client)
        client.api = copy(self.client.api)
        client.api.timeout = 10
        try:
            container = client.containers.get(environment.external_id)
        except Exception as exc:
            if isinstance(exc, NotFound) or getattr(exc, "status_code", None) == 404:
                raise ResumeCheckError("container_missing") from None
            raise
        identity = self._identity_for_key_hash(owner["environment_key_sha256"])

        def inspect():
            container.reload()
            attrs = container.attrs
            labels = attrs.get("Config", {}).get("Labels") or {}
            expected = {
                LABEL_MANAGED: "true", LABEL_DEPLOYMENT: self.config.deployment_id,
                LABEL_NAMESPACE: self.config.namespace, LABEL_CLIENT: owner["client_id"],
                LABEL_IDENTITY: identity, LABEL_SPEC_HASH: owner["spec_sha256"],
            }
            if (attrs.get("Id") != environment.external_id
                    or attrs.get("Name", "").lstrip("/") != identity
                    or any(labels.get(k) != v for k, v in expected.items())):
                raise ResumeCheckError("container_identity_mismatch")
            state = attrs.get("State", {})
            if (state.get("Status") not in {"running", "exited"}
                    or state.get("Paused") or state.get("Restarting") or state.get("Dead")
                    or bool(state.get("Running")) != (state.get("Status") == "running")
                    or (state.get("Health") or {}).get("Status") in {"starting", "unhealthy"}):
                raise ResumeCheckError("container_not_resumable")
            return state

        before = dict(inspect())
        stream = None
        try:
            stream, metadata = container.get_archive(path)
            # Reject symlinks/devices before reading their archive payload.
            mode = metadata.get("mode", 0)
            if (metadata.get("linkTarget") or mode & 0o170000 not in {0o100000, 0}
                    or not 0 < metadata.get("size", 0) <= MAX_SESSION_BYTES):
                raise ResumeCheckError("session_file_invalid")
            archive = bytearray()
            for chunk in stream:
                if len(archive) + len(chunk) > MAX_SESSION_BYTES + 64 * 1024:
                    raise ResumeCheckError("session_file_size_invalid")
                archive.extend(chunk)
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
                member = tar.next()
                if (member is None or not member.isfile() or member.linkname
                        or member.name != PurePosixPath(path).name
                        or not 0 < member.size <= MAX_SESSION_BYTES):
                    raise ResumeCheckError("session_file_invalid")
                source = tar.extractfile(member)
                if source is None:
                    raise ResumeCheckError("session_file_invalid")
                with source:
                    content = source.read(MAX_SESSION_BYTES + 1)
                if len(content) != member.size or tar.next() is not None:
                    raise ResumeCheckError("session_file_invalid")
        except ResumeCheckError:
            raise
        except Exception as exc:
            if isinstance(exc, NotFound) or getattr(exc, "status_code", None) == 404:
                raise ResumeCheckError("session_file_missing") from None
            raise
        finally:
            close = getattr(stream, "close", None)
            if close:
                close()
        if inspect() != before:
            raise ResumeCheckError("resume_state_changed")
        return content

    def read_work_artifact(self, environment, run_id, attempt, path):
        """Read one bounded regular file strictly within this Run's working directory."""
        work = RunPaths.for_attempt(run_id, attempt).work
        result = self._container(environment.external_id).exec_run([
            "python3", "-c", _READ_WORK_ARTIFACT, work, path,
        ])
        if result.exit_code != 0 or not isinstance(result.output, bytes) or not 0 < len(result.output) <= 4 * 1024 * 1024:
            # Name the directory: Agents keep files in other places (a Step
            # directory, /tmp) and need to know where to copy them.
            raise ValueError(
                "artifact must be a regular 1-byte to 4-MiB file within this Run work directory "
                f"({work}); copy files from elsewhere into it first"
            )
        return result.output

    def start_process(
        self,
        environment: EnvironmentHandle,
        *,
        command: list[str],
        env: dict[str, str],
        cwd: str,
        timeout_seconds: int | None,
        idle_timeout_seconds: int | None,
    ) -> RuntimeProcess:
        return DockerProcess(
            self._container(environment.external_id),
            command,
            env,
            cwd,
            timeout_seconds=timeout_seconds,
            idle_timeout_seconds=idle_timeout_seconds,
        )

    def process_backend_identity(self, environment: EnvironmentHandle) -> dict:
        self._require_handle(environment)
        daemon_id = self.client.info().get("ID")
        if not isinstance(daemon_id, str) or not daemon_id:
            raise RuntimeError("Docker daemon identity unavailable")
        return {"kind": "docker", "daemon_id": daemon_id}

    def reuse(self, client_id, spec, environment_id, external_id):
        """Start the exact retained container; never provision a replacement."""
        key_hash = self.key_hash(client_id, spec.environment_key)
        with self._lock(key_hash):
            with self.database.connection() as conn:
                row = conn.execute(select(environments).where(
                    environments.c.namespace == self.config.namespace,
                    environments.c.deployment_id == self.config.deployment_id,
                    environments.c.client_id == client_id,
                    environments.c.id == environment_id,
                    environments.c.external_id == external_id,
                    environments.c.environment_key_sha256 == key_hash,
                    environments.c.spec_sha256 == canonical_sha256(spec),
                )).mappings().one_or_none()
            if row is None:
                raise LookupError("original report workspace identity changed")
            container = self._owned_container(external_id)
            if container is None:
                raise LookupError("original report workspace is unavailable")
            labels = container.attrs.get("Config", {}).get("Labels") or {}
            if (container.id != external_id or labels.get(LABEL_NAMESPACE) != self.config.namespace
                    or labels.get(LABEL_CLIENT) != client_id
                    or labels.get(LABEL_SPEC_HASH) != canonical_sha256(spec)):
                raise LookupError("original report workspace identity changed")
            if container.status == "exited":
                container.start()
                container.reload()
            if container.status != "running":
                raise RuntimeError("original report workspace is not runnable")
            self._publish_traffic()
            from dispatcher_contracts import EnvironmentState
            from sqlalchemy import update

            from agent_dispatcher.persistence import utcnow

            self._update_state(environment_id, EnvironmentState.ACTIVE)
            with self.database.transaction() as conn:
                conn.execute(update(environments).where(environments.c.id == environment_id).values(last_used_at=utcnow()))
            return self.handle(environment_id, client_id)

    def confirm_environment_destroyed(self, ref: dict) -> dict | None:
        from docker.errors import NotFound

        external_id = ref.get("external_id", "")
        if not re.fullmatch(r"[a-f0-9]{64}", external_id) or not ref.get("nonce"):
            raise ValueError("destruction proof requires an exact Docker container identity")
        with self.database.connection() as conn:
            owner = conn.execute(select(environments).where(
                environments.c.id == ref.get("environment_id"),
                environments.c.namespace == self.config.namespace,
                environments.c.deployment_id == self.config.deployment_id,
                environments.c.runtime_kind == "docker",
            )).mappings().one_or_none()
        if owner is None:
            raise LookupError("execution environment is not owned by this backend")
        expected = ref.get("backend_identity")
        if not isinstance(expected, dict) or expected.get("kind") != "docker" or not expected.get("daemon_id"):
            raise RuntimeError("Docker process has no durable backend identity")
        if self.client.info().get("ID") != expected["daemon_id"]:
            raise RuntimeError("Docker backend identity mismatch")
        try:
            self.client.api.inspect_container(external_id)
        except NotFound:
            # Re-check identity: a connection/config change must not turn a 404
            # from another Docker daemon into permission to release this lease.
            if self.client.info().get("ID") != expected["daemon_id"]:
                raise RuntimeError("Docker backend identity changed during inspection")
            return {
                "state": "stopped", "proof": "container_deleted",
                "nonce": ref["nonce"], "environment": external_id,
                "environment_id": ref["environment_id"],
                "namespace": self.config.namespace, "backend_identity": expected,
                "observed_at": datetime.now(timezone.utc).isoformat(),
            }
        # Even an exited container may be restarted. Only deletion is terminal.
        return None

    def confirm_environment_stopped(self, ref: dict) -> dict | None:
        """Prove a single-use launcher died while retaining its container files.

        An exited flag alone is insufficient: a delayed Docker exec may run on
        restart. The launcher's durable identity is written under its flock
        BEFORE forking and permanently prevents reuse of that nonce.
        """
        external_id = ref.get("external_id", "")
        nonce = ref.get("nonce", "")
        identity = ref.get("identity")
        if (
            not re.fullmatch(r"[a-f0-9]{64}", external_id)
            or not re.fullmatch(r"[a-f0-9]{32}", nonce)
            or ref.get("directory") != f"/tmp/agent-dispatcher-pool/{nonce}"
            or not isinstance(identity, dict)
            or not all(identity.get(k) for k in ("pid", "starttime", "boot_id"))
        ):
            return None
        with self.database.connection() as conn:
            owner = conn.execute(select(environments).where(
                environments.c.id == ref.get("environment_id"),
                environments.c.namespace == self.config.namespace,
                environments.c.deployment_id == self.config.deployment_id,
                environments.c.runtime_kind == "docker",
            )).mappings().one_or_none()
        if owner is None:
            raise LookupError("execution environment is not owned by this backend")
        expected = ref.get("backend_identity")
        if not isinstance(expected, dict) or expected.get("kind") != "docker" or not expected.get("daemon_id"):
            return None
        if self.client.info().get("ID") != expected["daemon_id"]:
            raise RuntimeError("Docker backend identity mismatch")

        def stopped_state():
            attrs = self.client.api.inspect_container(external_id)
            labels = attrs.get("Config", {}).get("Labels") or {}
            state = attrs.get("State", {})
            if (
                attrs.get("Id") != external_id
                or labels.get(LABEL_NAMESPACE) != self.config.namespace
                or labels.get(LABEL_DEPLOYMENT) != self.config.deployment_id
                or labels.get(LABEL_CLIENT) != owner["client_id"]
                or state.get("Status") != "exited"
                or state.get("Running") is not False
                or state.get("Paused") is not False
                or state.get("Restarting") is not False
                or state.get("Pid") != 0
                or not state.get("StartedAt")
                or not state.get("FinishedAt")
            ):
                return None
            return {key: state[key] for key in ("StartedAt", "FinishedAt")}

        before = stopped_state()
        if before is None:
            return None
        container = self.client.containers.get(external_id)
        marker = {"nonce": nonce, "environment": external_id}
        for name, value in (
            ("prepared", marker), ("identity", {**identity, **marker}),
        ):
            chunks, _ = container.get_archive(f"{ref['directory']}/{name}")
            payload = bytearray()
            for chunk in chunks:
                payload.extend(chunk)
                if len(payload) > 65_536:
                    return None
            with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
                members = archive.getmembers()
                if len(members) != 1 or not members[0].isfile() or members[0].size > 4096:
                    return None
                if json.load(archive.extractfile(members[0])) != value:
                    return None
        if stopped_state() != before or self.client.info().get("ID") != expected["daemon_id"]:
            return None
        return {
            **marker, **identity, "state": "stopped", "proof": "container_stopped",
            "environment_id": ref["environment_id"],
            "namespace": self.config.namespace, "backend_identity": expected,
            "container_state": before,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }

    def ensure(
        self,
        client_id: str,
        spec: RuntimeSpec,
        *,
        preserve_existing: bool = False,
    ) -> EnvironmentHandle:
        # Container rebuilds on spec-hash changes inside ManagedExecutionRuntime.ensure
        # must preserve the persistent browser volume across recreations.
        self._recreating.active = True
        try:
            return super().ensure(
                client_id, spec, preserve_existing=preserve_existing
            )
        finally:
            self._recreating.active = False

    def destroy(self, environment: EnvironmentHandle) -> None:
        from dispatcher_contracts import EnvironmentState

        self._require_handle(environment)
        client_id, identity = self._environment_identity_for_id(environment.id)
        self._destroy_external(
            environment.external_id,
            client_id=client_id,
            identity=identity,
        )
        self._update_state(environment.id, EnvironmentState.DESTROYED)

    def cleanup_orphans(self, *, destroy: bool = True) -> list[str]:
        from dispatcher_contracts import EnvironmentState

        with self.database.connection() as conn:
            known = {
                str(row[0])
                for row in conn.execute(select(environments.c.external_id))
                if row[0]
            }
            active_rows = (
                conn.execute(
                    select(
                        environments.c.client_id,
                        environments.c.environment_key_sha256,
                    ).where(
                        environments.c.namespace == self.config.namespace,
                        environments.c.deployment_id == self.config.deployment_id,
                        environments.c.runtime_kind == "docker",
                        environments.c.state != EnvironmentState.DESTROYED.value,
                    )
                )
                .mappings()
                .all()
            )
        known_owners: set[tuple[str, str]] = set()
        known_volume_names: set[str] = set()
        for row in active_rows:
            row_client = str(row["client_id"])
            row_identity = self._identity_for_key_hash(
                str(row["environment_key_sha256"])
            )
            known_owners.add((row_client, row_identity))
            known_volume_names.add(
                self._browser_volume_name(row_client, row_identity)
            )

        removed_containers: list[str] = []
        for container in self._managed_containers():
            if container.id in known:
                labels = container.attrs.get("Config", {}).get("Labels") or {}
                if vol_name := labels.get(LABEL_BROWSER_STATE):
                    known_volume_names.add(str(vol_name))
                c_client = labels.get(LABEL_CLIENT)
                c_identity = labels.get(LABEL_IDENTITY)
                if c_client and c_identity:
                    known_owners.add((str(c_client), str(c_identity)))
                for mount in container.attrs.get("Mounts") or []:
                    if (
                        isinstance(mount, dict)
                        and mount.get("Type") == "volume"
                        and mount.get("Name")
                    ):
                        known_volume_names.add(str(mount["Name"]))
                continue
            removed_containers.append(container.id)
            if destroy:
                container.remove(force=True)
            else:
                container.stop(timeout=1)
        if removed_containers:
            self._publish_traffic()

        removed_volumes: list[str] = []
        if destroy:
            removed_volumes = self._cleanup_orphan_browser_volumes(
                known_owners=known_owners,
                known_volume_names=known_volume_names,
            )
        return [*removed_containers, *removed_volumes]

    def _publish_traffic(self) -> None:
        """Recording attribution is best effort."""
        path = self.config.docker.traffic_control_file if self.config.docker else None
        if not path:
            return
        try:
            traffic.publish(path, self.database, self._managed_containers)
        except Exception:
            LOG.exception("cannot publish Worker traffic attribution to %s", path)

    def _environment(self, profile: RuntimeProfileConfig, spec: RuntimeSpec) -> dict[str, str]:
        if profile.egress_proxy is None:
            return dict(profile.env)
        # Control plane and models go direct; everything else is target traffic.
        # The gateway also tunnels LLM hosts unrecorded, covering keys added later.
        workspace = spec.workspace
        direct = [
            egress.host(self.config.runtime_public_url),
            *(egress.host(callback.base_url) for client in self.config.clients.values()
              for callback in client.callbacks.values()),
            egress.host(getattr(workspace, "source_url", None)),
            *traffic.llm_hosts(self.database),
        ]
        return {**profile.env, **egress.proxy_env(profile.egress_proxy, direct)}

    def _ensure_external(
        self,
        client_id: str,
        identity: str,
        profile: RuntimeProfileConfig,
        spec: RuntimeSpec,
        existing_external_id: str | None,
    ) -> ExternalEnvironment:
        options = dict(profile.options)
        browser_state = options.pop("browser_state_volume", False)
        if not isinstance(browser_state, bool):
            raise ValueError("browser_state_volume must be a boolean")
        browser_volume = None
        if browser_state:
            self._validate_browser_mounts(options)
            browser_volume = self._browser_volume(client_id, identity, profile, options)
            from docker.types import Mount

            options["mounts"] = [
                *options.get("mounts", []),
                Mount(BROWSER_STATE_PATH, browser_volume, type="volume", no_copy=True),
            ]
        spec_hash = canonical_sha256(spec)
        container = self._owned_container(existing_external_id) if existing_external_id else None
        if container is None:
            matches = self.client.containers.list(
                all=True,
                filters={
                    "label": [
                        f"{LABEL_MANAGED}=true",
                        f"{LABEL_DEPLOYMENT}={self.config.deployment_id}",
                        f"{LABEL_IDENTITY}={identity}",
                    ]
                },
            )
            container = matches[0] if matches else None
        if container is not None:
            container.reload()
            labels = container.attrs.get("Config", {}).get("Labels") or {}
            if (labels.get(LABEL_SPEC_HASH) != spec_hash
                    or labels.get(LABEL_BROWSER_STATE) != browser_volume):
                self._remove_container(container)
                container = None
        if container is None:
            labels = {
                LABEL_MANAGED: "true",
                LABEL_DEPLOYMENT: self.config.deployment_id,
                LABEL_NAMESPACE: self.config.namespace,
                LABEL_CLIENT: client_id,
                LABEL_IDENTITY: identity,
                LABEL_SPEC_HASH: spec_hash,
            }
            if browser_volume:
                labels[LABEL_BROWSER_STATE] = browser_volume
            if project := traffic.project_of(spec.environment_key):
                labels[traffic.PROJECT_LABEL] = project
            restricted = profile.egress_policy == "restricted"
            container = self.client.containers.run(
                profile.image,
                options.pop("command", ["sleep", "infinity"]),
                detach=True,
                name=identity[:120],
                labels=labels,
                network_mode=None if restricted else profile.network_mode,
                network_disabled=restricted,
                cap_add=profile.capabilities or None,
                environment=self._environment(profile, spec) or None,
                extra_hosts=options.pop(
                    "extra_hosts", {"host.docker.internal": "host-gateway"}
                ),
                **options,
            )
        else:
            state = container.attrs.get("State", {}).get("Status")
            if state != "running":
                container.start()
        self._publish_traffic()
        self._provision_workspace(container, spec)
        for command in profile.setup_commands:
            result = container.exec_run(["sh", "-lc", command])
            if result.exit_code != 0:
                raise RuntimeError(
                    f"Docker runtime profile setup failed: {command[:120]}"
                )
        return ExternalEnvironment(container.id, "active", {})

    def browser_request(self, environment, command: dict) -> dict:
        from agent_dispatcher.runtimes.docker.browser import request

        self._require_handle(environment)
        return request(self._container(environment.external_id), command)

    @staticmethod
    def _validate_browser_mounts(options: dict) -> None:
        # Do not let another mount shadow this volume (including an ancestor).
        targets = [mount.get("Target", "") for mount in options.get("mounts", [])]
        volumes = options.get("volumes", {})
        if not isinstance(volumes, dict) or options.get("volumes_from"):
            raise ValueError("browser_state_volume requires explicit mount destinations")
        targets.extend(value.get("bind", "") for value in volumes.values())
        targets.extend(options.get("tmpfs", {}).keys())
        path = PurePosixPath(BROWSER_STATE_PATH)
        if any(target and (path.is_relative_to(PurePosixPath(target))
                          or PurePosixPath(target).is_relative_to(path)) for target in targets):
            raise ValueError("browser_state_volume conflicts with another mount")

    def _identity_for_key_hash(self, key_hash: str) -> str:
        digest = key_hash
        if self.config.namespace != "default":
            digest = hashlib.sha256(
                f"{self.config.namespace}\0{digest}".encode()
            ).hexdigest()
        deployment = "".join(
            character if character.isalnum() else "-"
            for character in self.config.deployment_id.lower()
        ).strip("-")[:24]
        return f"ad-{deployment}-{digest[:32]}"

    def _browser_volume_labels(self, client_id: str, identity: str) -> dict[str, str]:
        return {
            LABEL_MANAGED: "true",
            LABEL_DEPLOYMENT: self.config.deployment_id,
            LABEL_NAMESPACE: self.config.namespace,
            LABEL_CLIENT: client_id,
            LABEL_IDENTITY: identity,
            LABEL_BROWSER_STATE: "true",
        }

    def _browser_volume_name(self, client_id: str, identity: str) -> str:
        labels = self._browser_volume_labels(client_id, identity)
        digest = hashlib.sha256(json.dumps(labels, sort_keys=True).encode()).hexdigest()
        return f"agent-browser-{digest}"

    def _browser_volume(self, client_id, identity, profile, options) -> str:
        from docker.errors import NotFound
        from docker.types import Mount

        labels = self._browser_volume_labels(client_id, identity)
        name = self._browser_volume_name(client_id, identity)
        try:
            volume = self.client.volumes.get(name)
        except NotFound:
            volume = self.client.volumes.create(name=name, driver="local", labels=labels)
        volume.reload()
        actual = volume.attrs.get("Labels") or {}
        if any(actual.get(key) != value for key, value in labels.items()):
            raise RuntimeError("refusing to reuse a browser state volume owned elsewhere")
        # Also reject externally configured local-driver bind/NFS volumes.
        if volume.attrs.get("Driver") != "local" or volume.attrs.get("Options"):
            raise RuntimeError("browser state volume must be a plain local Docker volume")
        user = options.get("user")
        if user is None:
            user = self.client.images.get(profile.image).attrs.get("Config", {}).get("User")
        user = str(user or "0")
        # Retry initialization even for existing volumes: a prior helper may have
        # failed after creation. The helper leaves every populated volume alone.
        # Never run the image entrypoint, import profile env, or recurse/chown HOME.
        self.client.containers.run(
            profile.image,
            ["-ec",
             # create is idempotent: a concurrent creator may already have
             # populated this owned volume. Never reinitialize its contents.
             'for item in "$2"/* "$2"/.[!.]* "$2"/..?*; do '
             'if [ -e "$item" ] || [ -L "$item" ]; then exit 0; fi; done; '
             'chown -h -- "$1" "$2"; chmod 0700 -- "$2"',
             "browser-volume-init", user, BROWSER_STATE_PATH],
            entrypoint=["/bin/sh"], user="0:0", remove=True,
            network_disabled=True, read_only=True,
            cap_drop=["ALL"], cap_add=["CHOWN", "FOWNER", "DAC_OVERRIDE"],
            security_opt=["no-new-privileges:true"],
            mounts=[Mount(BROWSER_STATE_PATH, name, type="volume", no_copy=True)],
            labels=labels,
        )
        return name

    def _provision_workspace(self, container, spec: RuntimeSpec) -> None:
        container.exec_run(["sh", "-lc", WORKSPACE_INIT])
        workspace = spec.workspace
        if workspace is None:
            return
        marker = container.exec_run(
            ["sh", "-lc", f"cat {WORKSPACE_MARKER} 2>/dev/null || true"]
        )
        current = marker.output.decode(errors="replace").strip() if isinstance(marker.output, bytes) else str(marker.output or "").strip()
        if current == workspace.identity:
            return
        result = container.exec_run(["sh", "-lc", workspace_fetch_command(workspace)])
        if result.exit_code != 0:
            output = result.output.decode(errors="replace") if isinstance(result.output, bytes) else str(result.output)
            raise RuntimeError(f"Docker workspace provisioning failed: {output}")

    @staticmethod
    def _runs_browser_service(container) -> bool:
        return "CYBER_AGENT_BROWSER_SERVICE=1" in (container.attrs.get("Config", {}).get("Env") or [])

    def _remove_container(self, container) -> None:
        if self._runs_browser_service(container) and container.attrs.get("State", {}).get("Status") == "running":
            container.stop(timeout=10)  # Let the browser service flush its native profile.
        container.remove(force=True)

    def _stop_external(self, external_id: str) -> None:
        container = self._owned_container(external_id)
        if container is not None:
            container.stop(timeout=10 if self._runs_browser_service(container) else 1)
            self._publish_traffic()

    def _destroy_external(
        self,
        external_id: str,
        *,
        client_id: str | None = None,
        identity: str | None = None,
        reclaim_browser_volume: bool | None = None,
    ) -> None:
        should_reclaim = (
            not getattr(self._recreating, "active", False)
            if reclaim_browser_volume is None
            else reclaim_browser_volume
        )
        container = self._owned_container(external_id)
        browser_volume_name: str | None = None
        effective_client = client_id
        effective_identity = identity
        if container is not None:
            labels = container.attrs.get("Config", {}).get("Labels") or {}
            browser_volume_name = labels.get(LABEL_BROWSER_STATE) or None
            effective_client = effective_client or labels.get(LABEL_CLIENT)
            effective_identity = effective_identity or labels.get(LABEL_IDENTITY)
            self._remove_container(container)
            self._publish_traffic()
        if not should_reclaim:
            return
        if effective_client is None or effective_identity is None:
            db_client, db_identity = self._environment_identity_for_external_id(
                external_id
            )
            effective_client = effective_client or db_client
            effective_identity = effective_identity or db_identity
        if browser_volume_name:
            self._remove_browser_volume(
                browser_volume_name,
                client_id=effective_client,
                identity=effective_identity,
            )
        elif effective_client and effective_identity:
            self._reclaim_browser_volumes_by_identity(
                effective_client, effective_identity
            )

    def _environment_identity_for_id(
        self, environment_id: str
    ) -> tuple[str | None, str | None]:
        with self.database.connection() as conn:
            row = (
                conn.execute(
                    select(
                        environments.c.client_id,
                        environments.c.environment_key_sha256,
                    ).where(
                        environments.c.id == environment_id,
                        environments.c.namespace == self.config.namespace,
                        environments.c.deployment_id == self.config.deployment_id,
                        environments.c.runtime_kind == "docker",
                    )
                )
                .mappings()
                .one_or_none()
            )
        if row is None:
            return None, None
        return (
            str(row["client_id"]),
            self._identity_for_key_hash(str(row["environment_key_sha256"])),
        )

    def _environment_identity_for_external_id(
        self, external_id: str
    ) -> tuple[str | None, str | None]:
        with self.database.connection() as conn:
            row = (
                conn.execute(
                    select(
                        environments.c.client_id,
                        environments.c.environment_key_sha256,
                    ).where(
                        environments.c.external_id == external_id,
                        environments.c.namespace == self.config.namespace,
                        environments.c.deployment_id == self.config.deployment_id,
                        environments.c.runtime_kind == "docker",
                    )
                )
                .mappings()
                .first()
            )
        if row is None:
            return None, None
        return (
            str(row["client_id"]),
            self._identity_for_key_hash(str(row["environment_key_sha256"])),
        )

    def _is_owned_browser_volume(
        self,
        volume,
        *,
        client_id: str | None = None,
        identity: str | None = None,
    ) -> bool:
        attrs = getattr(volume, "attrs", None)
        if not isinstance(attrs, dict):
            return False
        labels = attrs.get("Labels")
        if not isinstance(labels, dict):
            return False
        if (
            labels.get(LABEL_MANAGED) != "true"
            or labels.get(LABEL_DEPLOYMENT) != self.config.deployment_id
            or labels.get(LABEL_NAMESPACE) != self.config.namespace
            or labels.get(LABEL_BROWSER_STATE) != "true"
        ):
            return False
        if client_id is not None and labels.get(LABEL_CLIENT) != client_id:
            return False
        if identity is not None and labels.get(LABEL_IDENTITY) != identity:
            return False
        return True

    def _remove_browser_volume(
        self,
        volume_name: str,
        *,
        client_id: str | None = None,
        identity: str | None = None,
    ) -> bool:
        from docker.errors import APIError, NotFound

        volumes_api = getattr(self.client, "volumes", None)
        if volumes_api is None or not volume_name:
            return False
        try:
            volume = volumes_api.get(volume_name)
            volume.reload()
        except NotFound:
            return False
        except APIError as exc:
            LOG.warning(
                "failed to inspect browser state volume %s: %s",
                volume_name,
                exc,
            )
            return False
        if not self._is_owned_browser_volume(
            volume, client_id=client_id, identity=identity
        ):
            LOG.warning(
                "refusing to remove unowned browser state volume %s",
                volume_name,
            )
            return False
        try:
            volume.remove()
        except NotFound:
            return False
        except APIError as exc:
            LOG.warning(
                "failed to remove browser state volume %s: %s",
                volume_name,
                exc,
            )
            return False
        return True

    def _reclaim_browser_volumes_by_identity(
        self, client_id: str, identity: str
    ) -> None:
        from docker.errors import APIError, NotFound

        volumes_api = getattr(self.client, "volumes", None)
        if volumes_api is None:
            return
        expected_name = self._browser_volume_name(client_id, identity)
        self._remove_browser_volume(
            expected_name, client_id=client_id, identity=identity
        )
        checked = {expected_name}
        try:
            matches = volumes_api.list(
                filters={
                    "label": [
                        f"{LABEL_MANAGED}=true",
                        f"{LABEL_DEPLOYMENT}={self.config.deployment_id}",
                        f"{LABEL_NAMESPACE}={self.config.namespace}",
                        f"{LABEL_CLIENT}={client_id}",
                        f"{LABEL_IDENTITY}={identity}",
                        f"{LABEL_BROWSER_STATE}=true",
                    ]
                }
            )
        except APIError as exc:
            LOG.warning(
                "failed to list browser state volumes for identity %s: %s",
                identity,
                exc,
            )
            return
        for volume in matches or []:
            try:
                volume.reload()
            except NotFound:
                continue
            except APIError as exc:
                LOG.warning(
                    "failed to inspect browser state volume for identity %s: %s",
                    identity,
                    exc,
                )
                continue
            raw_name = getattr(volume, "name", None)
            volume_name = (
                raw_name
                if isinstance(raw_name, str) and raw_name
                else (volume.attrs or {}).get("Name")
            )
            if volume_name in checked:
                continue
            if not self._is_owned_browser_volume(
                volume, client_id=client_id, identity=identity
            ):
                LOG.warning(
                    "refusing to remove unowned browser state volume %s",
                    volume_name,
                )
                continue
            try:
                volume.remove()
            except NotFound:
                continue
            except APIError as exc:
                LOG.warning(
                    "failed to remove browser state volume %s: %s",
                    volume_name,
                    exc,
                )

    def _cleanup_orphan_browser_volumes(
        self,
        *,
        known_owners: set[tuple[str, str]],
        known_volume_names: set[str],
    ) -> list[str]:
        from docker.errors import APIError, NotFound

        volumes_api = getattr(self.client, "volumes", None)
        if volumes_api is None:
            return []
        try:
            volumes = volumes_api.list(
                filters={
                    "label": [
                        f"{LABEL_MANAGED}=true",
                        f"{LABEL_DEPLOYMENT}={self.config.deployment_id}",
                        f"{LABEL_BROWSER_STATE}=true",
                    ]
                }
            )
        except APIError as exc:
            LOG.warning("failed to list managed browser state volumes: %s", exc)
            return []

        reclaimed: list[str] = []
        for volume in volumes or []:
            try:
                volume.reload()
            except NotFound:
                continue
            except APIError as exc:
                LOG.warning("failed to inspect managed browser state volume: %s", exc)
                continue
            if not self._is_owned_browser_volume(volume):
                continue
            attrs = volume.attrs or {}
            labels = attrs.get("Labels") or {}
            raw_name = getattr(volume, "name", None)
            volume_name = (
                raw_name
                if isinstance(raw_name, str) and raw_name
                else attrs.get("Name")
            )
            owner = (labels.get(LABEL_CLIENT), labels.get(LABEL_IDENTITY))
            if (
                (isinstance(volume_name, str) and volume_name in known_volume_names)
                or owner in known_owners
            ):
                continue
            try:
                volume.remove()
            except NotFound:
                continue
            except APIError as exc:
                LOG.warning(
                    "failed to remove orphaned browser state volume %s: %s",
                    volume_name,
                    exc,
                )
                continue
            LOG.info("reclaimed orphaned browser state volume %s", volume_name)
            if isinstance(volume_name, str) and volume_name:
                reclaimed.append(volume_name)
        return reclaimed

    def _owned_container(self, external_id: str | None):
        from docker.errors import NotFound

        if not external_id:
            return None
        try:
            container = self.client.containers.get(external_id)
            container.reload()
        except NotFound:
            return None
        labels = container.attrs.get("Config", {}).get("Labels") or {}
        if (
            labels.get(LABEL_MANAGED) != "true"
            or labels.get(LABEL_DEPLOYMENT) != self.config.deployment_id
        ):
            raise RuntimeError("refusing to manage a Docker container owned elsewhere")
        if labels.get(LABEL_NAMESPACE) != self.config.namespace:
            raise RuntimeError(
                "refusing to manage a Docker container in another namespace"
            )
        return container

    def _managed_containers(self):
        from docker.errors import NotFound

        # docker-py inspects each listed container; one that is removed between
        # the list call and that inspect surfaces as NotFound. The vanished
        # container is simply absent from the next listing, so retry briefly.
        containers = None
        for attempt in range(3):
            try:
                containers = self.client.containers.list(
                    all=True,
                    filters={
                        "label": [
                            f"{LABEL_MANAGED}=true",
                            f"{LABEL_DEPLOYMENT}={self.config.deployment_id}",
                        ]
                    },
                )
                break
            except NotFound:
                LOG.warning(
                    "managed container list race (attempt=%s); retrying",
                    attempt + 1,
                )
                if attempt == 2:
                    raise
                time.sleep(0.1)

        return [
            container for container in containers
            if (container.attrs.get("Config", {}).get("Labels") or {}).get(LABEL_NAMESPACE)
            == self.config.namespace
        ]

    def _container(self, external_id: str):
        container = self._owned_container(external_id)
        if container is None:
            raise RuntimeError("Docker execution environment no longer exists")
        return container

    @staticmethod
    def _text_archive(path: str, content: str) -> tuple[str, bytes]:
        target = PurePosixPath(path)
        if not target.is_absolute() or any(part in {"", ".", ".."} for part in target.parts[1:]):
            raise ValueError("Docker file path must be a normalized absolute path")
        archive_root = PurePosixPath("/")
        relative = target.relative_to(archive_root)
        payload = content.encode()
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            # Docker creates missing parents itself. Directory entries would
            # reset existing worker-owned parents to root before chown repairs
            # them, denying concurrent session initialization access.
            info = tarfile.TarInfo(str(relative))
            info.size = len(payload)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(payload))
        return str(archive_root), stream.getvalue()
