from __future__ import annotations

import hashlib
import json
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from dispatcher_contracts import (
    EnvironmentState,
    ExecutionEnvironment,
    RuntimeSpec,
    canonical_sha256,
)
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from agent_dispatcher.config import DispatcherConfig, RuntimeProfileConfig
from agent_dispatcher.persistence import Database, environments, utcnow
from agent_dispatcher.runtimes.base import EnvironmentHandle


@dataclass(frozen=True, slots=True)
class ExternalEnvironment:
    external_id: str
    state: str
    links: dict[str, str]


class ManagedExecutionRuntime(ABC):
    def __init__(self, database: Database, config: DispatcherConfig) -> None:
        self.database = database
        self.config = config
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def ensure(self, client_id: str, spec: RuntimeSpec, *, preserve_existing=False) -> EnvironmentHandle:
        key_hash = self.key_hash(client_id, spec.environment_key)
        with self._lock(key_hash):
            with self.database.connection() as conn:
                row = (
                    conn.execute(
                        select(environments).where(
                            environments.c.namespace == self.config.namespace,
                            environments.c.client_id == client_id,
                            environments.c.runtime_kind == spec.kind.value,
                            environments.c.environment_key_sha256 == key_hash,
                        )
                    )
                    .mappings()
                    .one_or_none()
                )
            profile = self.config.runtime_profiles[spec.profile]
            spec_hash = canonical_sha256(spec)
            existing_external = row["external_id"] if row is not None else None
            if row is not None and preserve_existing:
                if row["spec_sha256"] != spec_hash:
                    raise ValueError("project runtime pin differs from its environment")
                if existing_external and row["state"] == EnvironmentState.ACTIVE.value:
                    return self.handle(row["id"], client_id)
            if row is not None and row["spec_sha256"] != spec_hash:
                if existing_external:
                    self._destroy_external(str(existing_external))
                existing_external = None
            environment_id = row["id"] if row is not None else f"env_{uuid.uuid4().hex}"
            now = utcnow()
            self._mark_creating(
                environment_id,
                client_id,
                key_hash,
                spec,
                spec_hash,
                now,
                row is None,
            )
            try:
                external = self._ensure_external(
                    client_id,
                    self.external_identity(client_id, spec.environment_key),
                    profile,
                    spec,
                    str(existing_external) if existing_external else None,
                )
            except Exception:
                with self.database.transaction() as conn:
                    conn.execute(
                        update(environments)
                        .where(environments.c.id == environment_id)
                        .values(state=EnvironmentState.ERROR.value, updated_at=utcnow())
                    )
                raise
            with self.database.transaction() as conn:
                conn.execute(
                    update(environments)
                    .where(environments.c.id == environment_id)
                    .values(
                        runtime_profile=spec.profile,
                        external_id=external.external_id,
                        state=EnvironmentState.ACTIVE.value,
                        spec_sha256=spec_hash,
                        links_json=json.dumps(external.links, ensure_ascii=False),
                        updated_at=utcnow(),
                        last_used_at=utcnow(),
                    )
                )
            return EnvironmentHandle(
                id=environment_id,
                external_id=external.external_id,
                state=EnvironmentState.ACTIVE.value,
                links=external.links,
            )

    def get(
        self, environment_id: str, client_id: str | None = None
    ) -> ExecutionEnvironment:
        with self.database.connection() as conn:
            row = (
                conn.execute(
                    select(environments).where(
                        environments.c.namespace == self.config.namespace,
                        environments.c.id == environment_id,
                    )
                )
                .mappings()
                .one_or_none()
            )
        if row is None or (client_id is not None and row["client_id"] != client_id):
            raise LookupError("execution environment does not exist")
        return self._model(row)

    def reuse(self, client_id, spec, environment_id, external_id):
        raise NotImplementedError("runtime cannot reuse a pinned report workspace")

    def browser_request(self, environment: EnvironmentHandle, command: dict) -> dict:
        raise NotImplementedError("project browsers are unsupported by this runtime")

    def process_backend_identity(self, environment: EnvironmentHandle) -> dict | None:
        # Backends without authoritative destruction proof keep requiring a process receipt.
        return None

    def confirm_environment_destroyed(self, ref: dict) -> dict | None:
        return None

    def confirm_environment_stopped(self, ref: dict) -> dict | None:
        return None

    def stop(self, environment: EnvironmentHandle) -> None:
        self._require_handle(environment)
        self._stop_external(environment.external_id)
        self._update_state(environment.id, EnvironmentState.STOPPED)

    def destroy(self, environment: EnvironmentHandle) -> None:
        self._require_handle(environment)
        self._destroy_external(environment.external_id)
        self._update_state(environment.id, EnvironmentState.DESTROYED)

    def _require_handle(self, environment: EnvironmentHandle) -> None:
        current = self.get(environment.id)
        if current.external_id != environment.external_id:
            raise LookupError("execution environment handle is stale")

    def handle(
        self, environment_id: str, client_id: str | None = None
    ) -> EnvironmentHandle:
        environment = self.get(environment_id, client_id)
        if not environment.external_id:
            raise LookupError("execution environment has no external handle")
        return EnvironmentHandle(
            id=environment.id,
            external_id=environment.external_id,
            state=environment.state.value,
            links=environment.links,
        )

    @staticmethod
    def key_hash(client_id: str, environment_key: str) -> str:
        return hashlib.sha256(f"{client_id}\0{environment_key}".encode()).hexdigest()

    def external_identity(self, client_id: str, environment_key: str) -> str:
        digest = self.key_hash(client_id, environment_key)
        deployment = "".join(
            character if character.isalnum() else "-"
            for character in self.config.deployment_id.lower()
        ).strip("-")[:24]
        # The default namespace keeps the unprefixed identity; named namespaces
        # cannot collide even when deployment_id/client/environment_key are reused.
        if self.config.namespace != "default":
            digest = hashlib.sha256(
                f"{self.config.namespace}\0{digest}".encode()
            ).hexdigest()
        return f"ad-{deployment}-{digest[:32]}"

    def _mark_creating(
        self,
        environment_id: str,
        client_id: str,
        key_hash: str,
        spec: RuntimeSpec,
        spec_hash: str,
        now,
        insert_new: bool,
    ) -> None:
        with self.database.transaction() as conn:
            if insert_new:
                try:
                    conn.execute(
                        insert(environments).values(
                            id=environment_id,
                            namespace=self.config.namespace,
                            client_id=client_id,
                            environment_key_sha256=key_hash,
                            runtime_kind=spec.kind.value,
                            runtime_profile=spec.profile,
                            deployment_id=self.config.deployment_id,
                            state=EnvironmentState.CREATING.value,
                            spec_sha256=spec_hash,
                            created_at=now,
                            updated_at=now,
                            last_used_at=now,
                        )
                    )
                    return
                except IntegrityError:
                    raise RuntimeError("execution environment creation raced") from None
            conn.execute(
                update(environments)
                .where(environments.c.id == environment_id)
                .values(
                    state=EnvironmentState.CREATING.value,
                    runtime_profile=spec.profile,
                    spec_sha256=spec_hash,
                    updated_at=now,
                    last_used_at=now,
                )
            )

    def _update_state(self, environment_id: str, state: EnvironmentState) -> None:
        with self.database.transaction() as conn:
            conn.execute(
                update(environments)
                .where(environments.c.id == environment_id)
                .values(state=state.value, updated_at=utcnow())
            )

    def _lock(self, key: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(key, threading.Lock())

    @staticmethod
    def _model(row: Any) -> ExecutionEnvironment:
        return ExecutionEnvironment(
            id=row["id"],
            client_id=row["client_id"],
            runtime_kind=row["runtime_kind"],
            runtime_profile=row["runtime_profile"],
            state=row["state"],
            external_id=row["external_id"],
            spec_sha256=row["spec_sha256"],
            links=json.loads(row["links_json"] or "{}"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            last_used_at=row["last_used_at"],
        )

    @abstractmethod
    def _ensure_external(
        self,
        client_id: str,
        identity: str,
        profile: RuntimeProfileConfig,
        spec: RuntimeSpec,
        existing_external_id: str | None,
    ) -> ExternalEnvironment: ...

    @abstractmethod
    def _stop_external(self, external_id: str) -> None: ...

    @abstractmethod
    def _destroy_external(self, external_id: str) -> None: ...
