from __future__ import annotations

import json
import os
import socket
import uuid
from contextlib import nullcontext
from datetime import timedelta

from sqlalchemy import select, update

from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.llm.binding_faults import blocked_bindings
from agent_dispatcher.llm.errors import PoolConfigError as PoolConfigError
from agent_dispatcher.llm.gateway_breaker import GatewayBreakers
from agent_dispatcher.llm.registry import ModelRegistry
from agent_dispatcher.persistence import Database, agent_runs, utcnow
from agent_dispatcher.persistence.tables import llm_keys
from agent_dispatcher.runs import rows as run_rows


class LlmPool:
    def __init__(self, database: Database, config: DispatcherConfig):
        self.database = database
        self.config = config
        self.registry = ModelRegistry(database, config)
        self.lock = self.registry.lock
        self.breakers = GatewayBreakers()
        # (snapshot, longest-first patterns); snapshots are immutable.
        self._redaction: tuple[object, list[str]] | None = None

    def route(self, profile_name: str, llm_model_id: str | None = None) -> dict | None:
        worker = self.config.worker_profiles.get(profile_name)
        if worker is None:
            raise PoolConfigError("worker profile unavailable")
        return self.model_route(llm_model_id)

    def model_route(self, llm_model_id: str | None) -> dict:
        """Route a registry model for Dispatcher-owned calls that have no worker."""
        with self.lock:
            snapshot = self.registry.snapshot
            model = snapshot.models.get(llm_model_id)
            if self.registry.admission_paused or not model or not model["enabled"]:
                raise PoolConfigError("model configuration unavailable")
            bindings = []
            for (key_id, model_id), binding in snapshot.bindings.items():
                key = snapshot.keys[key_id]
                if model_id == llm_model_id and binding["enabled"] and key["enabled"]:
                    bindings.append(
                        dict(
                            key_id=key_id,
                            upstream_model=binding["upstream_model"],
                            base_url=key["base_url"],
                            binding_revision=binding["binding_revision"],
                            credential_version=key["credential_version"],
                        )
                    )
            return {
                k: model[k]
                for k in (
                    "model_id",
                    "api",
                    "context_window",
                    "max_tokens",
                    "thinking",
                    "model_revision",
                )
            } | {"bindings": bindings}

    def ready(self, conn) -> bool:
        return self.registry.status().ready

    def candidates(
        self, route: dict, *, conn=None, include_blocked=False, include_paused=False
    ) -> list[str]:
        """Usable Keys for a route. ``include_blocked`` ignores every availability
        filter (quota and gateway pause) to ask what is configured; ``include_paused``
        only lets a recovery probe reach a paused gateway."""
        with self.lock:
            if self.registry.admission_paused:
                return []
            snapshot = self.registry.snapshot
            model = snapshot.models.get(route["model_id"])
            if not model or not model["enabled"] or model["api"] != route["api"]:
                return []
            keys = []
            for frozen in route["bindings"]:
                key = snapshot.keys.get(frozen["key_id"])
                binding = snapshot.bindings.get((frozen["key_id"], route["model_id"]))
                if (
                    key
                    and binding
                    and key["enabled"]
                    and binding["enabled"]
                    and binding["binding_revision"] == frozen["binding_revision"]
                    and binding["upstream_model"] == frozen["upstream_model"]
                    and key["credential_version"]
                    == frozen.get("credential_version", key["credential_version"])
                ):
                    keys.append(frozen["key_id"])
            with (
                nullcontext(conn) if conn is not None else self.database.connection()
            ) as conn:
                blocked = {} if include_blocked else blocked_bindings(conn)
                paused = set() if include_blocked or include_paused else self.breakers.paused()
                keys = [
                    key
                    for key in keys
                    if (key, route["model_id"]) not in blocked and key not in paused
                ]
                return list(
                    conn.execute(
                        select(llm_keys.c.key_id)
                        .where(llm_keys.c.key_id.in_(keys))
                        .order_by(llm_keys.c.last_allocated_at, llm_keys.c.key_id)
                    ).scalars()
                )

    def reserve(
        self, conn, run_id, attempt, route, key_id, replica, expires, *, include_paused=False
    ) -> bool:
        # Caller holds the process lock until attempt/lease/Key commit together.
        if key_id not in self.candidates(route, include_paused=include_paused):
            return False
        key = lease_store.lock_reservation_key(conn, key_id)
        if (key_id, route["model_id"]) in blocked_bindings(conn, key_id=key_id, locking=True):
            return False
        return lease_store.reserve(conn, run_id, attempt, route, key_id, expires, key=key, clock=utcnow)

    def direct_scope(self):
        return lease_store.direct_scope(self.config.namespace)

    def reserve_direct(self, route, client_id, timeout_seconds, *, include_paused=False):
        identity = "direct-http/" + uuid.uuid4().hex
        with self.lock, self.database.transaction() as conn:
            for key_id in self.candidates(route, conn=conn, include_paused=include_paused):
                if not self.reserve(
                    conn,
                    identity,
                    1,
                    route,
                    key_id,
                    None,
                    utcnow() + timedelta(seconds=timeout_seconds + 60),
                    include_paused=include_paused,
                ):
                    continue
                key = (
                    conn.execute(select(llm_keys).where(llm_keys.c.key_id == key_id))
                    .mappings()
                    .one()
                )
                if self.registry.cipher is None:
                    raise PoolConfigError("credential unavailable")
                secret = self.registry.cipher.decrypt(
                    key_id, key["secret_ciphertext"], key["encryption_key_id"]
                )
                lease_store.set_direct_owner(conn, identity, {
                            "kind": "direct-http-v1",
                            "namespace": self.config.namespace,
                            "client_id": client_id,
                            "host": socket.gethostname(),
                            "host_node": str(uuid.getnode()),
                            "pid": os.getpid(),
                            "pid_scope": lease_store.direct_pid_scope(),
                            **lease_store.direct_owner_binding(),
                        })
                binding = next(b for b in route["bindings"] if b["key_id"] == key_id)
                return identity, binding, secret
        return None

    def release_direct(self, identity, *, orphan=False):
        """Close the HTTP transport before relinquishing its occupancy."""
        with self.lock, self.database.transaction() as conn:
            return lease_store.release_direct(conn, identity, self.config.namespace, orphan=orphan, clock=utcnow)

    def recover_direct(self):
        with self.database.connection() as conn:
            identities = lease_store.expired_direct(conn, self.config.namespace, utcnow())
        return sum(
            self.release_direct(identity, orphan=True) for identity in identities
        )

    def profile(self, claimed):
        worker = self.config.worker_profiles[claimed.spec.worker_profile]
        env = worker.env | {"PI_MODEL_PROXY_POLICY": worker.model_proxy_policy}
        if not claimed.llm_key_id:
            return worker.model_copy(deep=True, update={"env": env})
        lease = self.lease(claimed.run_id, claimed.attempt)
        route = claimed.llm_route
        if (
            not lease
            or lease["key_id"] != claimed.llm_key_id
            or lease["state"] not in {"reserved", "running"}
        ):
            raise PoolConfigError("attempt credential lease unavailable")
        binding = next(b for b in route["bindings"] if b["key_id"] == lease["key_id"])
        with self.database.connection() as conn:
            key = (
                conn.execute(
                    select(llm_keys).where(llm_keys.c.key_id == lease["key_id"])
                )
                .mappings()
                .one()
            )
        if (
            key["credential_version"] != lease["credential_version"]
            or self.registry.cipher is None
        ):
            raise PoolConfigError("attempt credential version unavailable")
        secret = self.registry.cipher.decrypt(
            key["key_id"], key["secret_ciphertext"], key["encryption_key_id"]
        )
        return worker.model_copy(
            deep=True,
            update={
                "env": env
                | {
                    "PI_API_KEY": secret,
                    "PI_BASE_URL": binding["base_url"],
                    "PI_MODEL": lease["upstream_model"],
                    "PI_API": route["api"],
                    "PI_THINKING": route["thinking"],
                    "PI_CONTEXT_WINDOW": str(route["context_window"]),
                    "PI_MAX_TOKENS": str(route["max_tokens"]),
                }
            },
        )

    def redaction_patterns(self) -> set[str]:
        """Snapshot credential representations once, including for streaming output."""
        return set(self._ordered_redactions())

    def _ordered_redactions(self) -> list[str]:
        # Decrypt each Key once per registry snapshot, not once per string.
        snapshot = self.registry.snapshot
        cached = self._redaction
        if cached is not None and cached[0] is snapshot:
            return cached[1]
        patterns = set()
        for key in snapshot.keys.values():
            if self.registry.cipher is None:
                continue
            secret = self.registry.cipher.decrypt(
                key["key_id"], key["secret_ciphertext"], key["encryption_key_id"]
            )
            representations = {
                secret,
                json.dumps(secret, ensure_ascii=False)[1:-1],
                json.dumps(secret, ensure_ascii=True)[1:-1],
                key["credential_fingerprint"],
            }
            patterns.update(representations)
        ordered = sorted(patterns - {""}, key=len, reverse=True)
        self._redaction = (snapshot, ordered)
        return ordered

    def redact(self, value: str) -> str:
        for representation in self._ordered_redactions():
            value = value.replace(representation, "[REDACTED]")
        return value

    def redact_data(self, value):
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, list):
            return [self.redact_data(item) for item in value]
        if isinstance(value, dict):
            return {
                self.redact_data(key): self.redact_data(item)
                for key, item in value.items()
            }
        return value

    def runtime_profiles(self, worker_name: str) -> list[str]:
        worker = self.config.worker_profiles[worker_name]
        return sorted(
            name
            for name in worker.runtime_profiles
            if name in self.config.runtime_profiles
        )

    @staticmethod
    def new_session(run_id: str) -> dict:
        from agent_dispatcher.runs.paths import RunPaths

        paths = RunPaths.for_attempt(run_id, 1)
        return dict(
            id=str(uuid.uuid4()),
            path=paths.home + "/.pi/agent/dispatcher/session.jsonl",
            home=paths.home,
            cwd=paths.work,
            initialized=False,
            environment_id=None,
            external_id=None,
        )

    def session_origin(self, run_id: str) -> str:
        with self.database.connection() as conn:
            origin = run_rows.session_origin(conn, run_id, self.config.namespace)
        if not origin:
            raise PoolConfigError("pool session origin unavailable")
        return origin

    def bind_session_environment(self, origin: str, environment) -> dict:
        with self.database.transaction() as conn:
            if not run_rows.lock_run_id(conn, origin, self.config.namespace):
                raise PoolConfigError("Run does not belong to this namespace")
            raw = conn.execute(
                select(agent_runs.c.llm_session_json)
                .where(agent_runs.c.id == origin)
                .with_for_update()
            ).scalar_one()
            if not raw:
                raise PoolConfigError(
                    "pool session reference missing; refusing a new session"
                )
            ref = json.loads(raw)
            if ref["external_id"] is not None and (
                ref["external_id"],
                ref["environment_id"],
            ) != (environment.external_id, environment.id):
                raise PoolConfigError(
                    "pool session environment changed; refusing a new session"
                )
            ref.update(
                external_id=environment.external_id, environment_id=environment.id
            )
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == origin)
                .values(llm_session_json=json.dumps(ref))
            )
            return ref

    def session_initialized(self, origin: str, expected: dict) -> None:
        with self.database.transaction() as conn:
            if not run_rows.lock_run_id(conn, origin, self.config.namespace):
                raise PoolConfigError("Run does not belong to this namespace")
            raw = conn.execute(
                select(agent_runs.c.llm_session_json)
                .where(agent_runs.c.id == origin)
                .with_for_update()
            ).scalar_one()
            ref = json.loads(raw)
            if any(
                ref[k] != expected[k]
                for k in ("id", "path", "cwd", "home", "external_id", "environment_id")
            ):
                raise PoolConfigError("pool session initialization identity changed")
            ref["initialized"] = True
            conn.execute(
                update(agent_runs)
                .where(agent_runs.c.id == origin)
                .values(llm_session_json=json.dumps(ref))
            )

    @staticmethod
    def unreleased(conn, run_id):
        return lease_store.unreleased(conn, run_id)

    def lease(self, run_id, attempt):
        return lease_store.get(self.database, self.config.namespace, run_id, attempt)

    @staticmethod
    def lock_lease(conn, run_id, attempt):
        return lease_store.lock_lease(conn, run_id, attempt)

    def mark_process(self, claimed, environment_id, ref):
        return lease_store.mark_process(self.database, self.config.namespace, claimed, environment_id, ref, clock=utcnow)

    def close_launches(self, run_id, attempt, *, recovery=False):
        return lease_store.close_launches(self.database, self.config.namespace, run_id, attempt, recovery=recovery, clock=utcnow)

    def stopped(self, run_id, attempt, *, confirmed, receipt=None, error=None):
        return lease_store.stopped(self.database, self.config.namespace, run_id, attempt, confirmed=confirmed, receipt=receipt, error=error, clock=utcnow)
