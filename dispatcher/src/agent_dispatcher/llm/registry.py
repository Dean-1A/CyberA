from __future__ import annotations

import threading
from dataclasses import dataclass
from types import MappingProxyType

from dispatcher_contracts.registry import (
    LlmBindingView,
    LlmConfigApplied,
    LlmConfigDifference,
    LlmConfigPreview,
    LlmConfigView,
    LlmKeyView,
    LlmModelView,
    LlmRegistryStatus,
)
from sqlalchemy import delete, insert, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.llm.secrets import CredentialCipher
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import (
    llm_binding_faults,
    llm_config_state,
    llm_key_models,
    llm_keys,
    llm_models,
)


class RegistryError(ValueError):
    def __init__(self, code: str, status: int = 422):
        self.code = code
        self.status = status
        super().__init__(code)


@dataclass(frozen=True)
class RegistrySnapshot:
    version: int
    keys: object
    models: object
    bindings: object


def immutable(rows):
    return MappingProxyType({k: MappingProxyType(dict(v)) for k, v in rows.items()})


class ModelRegistry:
    def __init__(self, database, config):
        self.database = database
        self.config = config
        self.lock = threading.RLock()
        settings = config.llm_registry
        self.cipher = (
            CredentialCipher(settings.master_key.get_secret_value())
            if settings
            else None
        )
        self.snapshot = RegistrySnapshot(0, immutable({}), immutable({}), immutable({}))
        self.admission_paused = True
        self.reload()

    @staticmethod
    def read_graph(conn):
        keys = {r["key_id"]: dict(r) for r in conn.execute(select(llm_keys)).mappings()}
        models = {
            r["model_id"]: dict(r) for r in conn.execute(select(llm_models)).mappings()
        }
        bindings = {
            (r["key_id"], r["model_id"]): dict(r)
            for r in conn.execute(select(llm_key_models)).mappings()
        }
        version = (
            conn.execute(
                select(llm_config_state.c.version).where(llm_config_state.c.id == 1)
            ).scalar_one_or_none()
            or 0
        )
        return version, keys, models, bindings

    def _load(self):
        with self.database.connection() as conn:
            version, keys, models, bindings = self.read_graph(conn)
        for identity, key in keys.items():
            if self.cipher is None:
                raise RegistryError("registry_encryption_unavailable", 503)
            secret = self.cipher.decrypt(
                identity, key["secret_ciphertext"], key["encryption_key_id"]
            )
            if self.cipher.fingerprint(secret) != key["credential_fingerprint"]:
                raise RegistryError("credential_fingerprint_mismatch", 503)
            self.check_url(key["base_url"])
        for binding in bindings.values():
            if binding["key_id"] not in keys or binding["model_id"] not in models:
                raise RegistryError("invalid_binding_reference")
        return RegistrySnapshot(
            version, immutable(keys), immutable(models), immutable(bindings)
        )

    def reload(self):
        with self.lock:
            self.admission_paused = True
            try:
                snapshot = self._load()
            except Exception:
                return False
            self.snapshot = snapshot
            self.admission_paused = False
            return True

    def stored_version(self):
        with self.database.connection() as conn:
            return (
                conn.execute(
                    select(llm_config_state.c.version).where(llm_config_state.c.id == 1)
                ).scalar_one_or_none()
                or 0
            )

    def refresh(self):
        """Reload when paused or when another Dispatcher sharing the DB applied a change."""
        if self.admission_paused or self.stored_version() != self.snapshot.version:
            return self.reload()
        return True

    def check_url(self, url):
        from dispatcher_contracts.registry import gateway_url

        try:
            gateway_url(url)
        except ValueError:
            raise RegistryError("gateway_url_invalid") from None

    def status(self):
        version = self.stored_version()
        ready = not self.admission_paused and any(
            b["enabled"]
            and self.snapshot.keys[b["key_id"]]["enabled"]
            and self.snapshot.models[b["model_id"]]["enabled"]
            for b in self.snapshot.bindings.values()
        )
        return LlmRegistryStatus(
            version=version,
            loaded_version=self.snapshot.version,
            ready=ready,
            admission_paused=self.admission_paused,
            reason="registry_reload_required"
            if self.admission_paused
            else (None if ready else "no_models"),
        )

    def view(self):
        with self.database.connection() as conn:
            version, keys, models, bindings = self.read_graph(conn)

        def views(cls, rows):
            return [cls(**{k: r[k] for k in cls.model_fields}) for r in rows.values()]

        return LlmConfigView(
            version=version,
            keys=views(LlmKeyView, keys),
            models=views(LlmModelView, models),
            bindings=views(LlmBindingView, bindings),
        )

    def _plan(self, conn, change, *, locking):
        if locking:
            conn.execute(
                select(llm_config_state.c.version)
                .where(llm_config_state.c.id == 1)
                .with_for_update()
            ).first()
        version, keys, models, bindings = self.read_graph(conn)
        if version != change.expected_version:
            raise RegistryError("config_version_conflict", 409)
        affected = (
            {k.key_id for k in change.keys}
            | set(change.delete_keys)
            | {b.key_id for b in [*change.bindings, *change.delete_bindings]}
        )
        changed_models = {m.model_id for m in change.models} | set(change.delete_models)
        affected |= {k for k, m in bindings if m in changed_models}
        if locking:
            for identity in sorted(affected):
                row = (
                    conn.execute(
                        select(llm_keys)
                        .where(llm_keys.c.key_id == identity)
                        .with_for_update()
                    )
                    .mappings()
                    .first()
                )
                if row:
                    keys[identity] = dict(row)
        writes = []
        differences = []
        blockers = []
        now = utcnow()

        def record(table, identity, old, values, resource, drain=False):
            changed = sorted(
                k for k, v in values.items() if old is None or old.get(k) != v
            )
            if not changed:
                return
            safe = [
                k
                for k in changed
                if k
                not in {
                    "secret_ciphertext",
                    "credential_fingerprint",
                    "encryption_key_id",
                }
            ]
            if "secret_ciphertext" in changed:
                safe.append("api_key")
            differences.append(
                LlmConfigDifference(
                    resource=resource,
                    **identity,
                    changed_fields=safe,
                    requires_drain=drain,
                )
            )
            writes.append(
                (
                    table,
                    identity,
                    values | {"updated_at": now} | ({} if old else {"created_at": now}),
                )
            )

        for item in change.keys:
            old = keys.get(item.key_id)
            self.check_url(item.base_url)
            values = item.model_dump()
            rotating = (
                item.api_key is not None
                and (
                    not old
                    or self.cipher.fingerprint(item.api_key.get_secret_value())
                    != old["credential_fingerprint"]
                )
                if self.cipher
                else False
            )
            if not old and item.api_key is None:
                raise RegistryError("new_key_requires_credential")
            if item.api_key is not None:
                if self.cipher is None:
                    raise RegistryError("registry_encryption_unavailable", 503)
                if rotating:
                    secret = item.api_key.get_secret_value()
                    values.update(
                        secret_ciphertext=self.cipher.encrypt(item.key_id, secret),
                        encryption_key_id=self.cipher.key_id,
                        credential_fingerprint=self.cipher.fingerprint(secret),
                        credential_version=(
                            old["credential_version"] + 1 if old else 1
                        ),
                    )
            drain = bool(old and (rotating or item.base_url != old["base_url"]))
            if drain and (old["enabled"] or old["in_use"]):
                blockers.append("key_must_be_disabled_and_drained")
            record(llm_keys, {"key_id": item.key_id}, old, values, "key", drain)
            keys[item.key_id] = (old or {}) | values
            if old and item.base_url != old["base_url"]:
                for identity, binding in list(bindings.items()):
                    if identity[0] == item.key_id:
                        updated = {"binding_revision": binding["binding_revision"] + 1}
                        record(
                            llm_key_models,
                            dict(key_id=identity[0], model_id=identity[1]),
                            binding,
                            updated,
                            "binding",
                            True,
                        )
                        bindings[identity] = binding | updated

        for item in change.models:
            old = models.get(item.model_id)
            if old and old["api"] != item.api:
                raise RegistryError("model_api_requires_new_identity", 409)
            values = item.model_dump()
            values["model_revision"] = (
                old["model_revision"]
                + int(any(old.get(k) != v for k, v in values.items()))
                if old
                else 1
            )
            record(llm_models, {"model_id": item.model_id}, old, values, "model")
            models[item.model_id] = (old or {}) | values
        for item in change.bindings:
            identity = (item.key_id, item.model_id)
            old = bindings.get(identity)
            if item.key_id not in keys or item.model_id not in models:
                raise RegistryError("invalid_binding_reference")
            values = item.model_dump()
            drain = bool(old and old["upstream_model"] != item.upstream_model)
            original_key = (
                conn.execute(select(llm_keys).where(llm_keys.c.key_id == item.key_id))
                .mappings()
                .first()
            )
            if drain and (old["enabled"] or (original_key and original_key["in_use"])):
                blockers.append("binding_must_be_disabled_and_drained")
            values["binding_revision"] = (
                old["binding_revision"]
                + int(old.get("upstream_model") != values["upstream_model"])
                if old
                # Key URL and upstream model changes can each bump a revision.
                # Start above revisions produced by every earlier config version.
                else 2 * version + 1
            )
            record(
                llm_key_models,
                dict(key_id=item.key_id, model_id=item.model_id),
                old,
                values,
                "binding",
                drain,
            )
            bindings[identity] = (old or {}) | values
        for item in change.delete_bindings:
            identity = item.model_dump()
            old = bindings.get((item.key_id, item.model_id))
            if old is None:
                raise RegistryError("binding_not_found")
            if old["enabled"]:
                blockers.append("binding_must_be_disabled")
            if lease_store.binding_in_use(
                conn, item.key_id, item.model_id, locking=locking
            ):
                blockers.append("binding_must_be_drained")
            writes.append((llm_key_models, identity, None))
            differences.append(
                LlmConfigDifference(
                    resource="binding",
                    **identity,
                    changed_fields=["deleted"],
                    requires_drain=True,
                )
            )
        for model_id in change.delete_models:
            old = models.get(model_id)
            if old is None:
                raise RegistryError("model_not_found")
            if old["enabled"]:
                blockers.append("model_must_be_disabled")
            if lease_store.model_in_use(conn, model_id):
                blockers.append("model_must_be_drained")
            for key_id, bound_model in bindings:
                if bound_model == model_id:
                    identity = {"key_id": key_id, "model_id": model_id}
                    writes.append((llm_key_models, identity, None))
                    differences.append(
                        LlmConfigDifference(
                            resource="binding",
                            **identity,
                            changed_fields=["deleted"],
                            requires_drain=True,
                        )
                    )
            writes.append((llm_models, {"model_id": model_id}, None))
            differences.append(
                LlmConfigDifference(
                    resource="model",
                    model_id=model_id,
                    changed_fields=["deleted"],
                    requires_drain=True,
                )
            )
        for key_id in change.delete_keys:
            old = keys.get(key_id)
            if old is None:
                raise RegistryError("key_not_found")
            if old["enabled"]:
                blockers.append("key_must_be_disabled")
            if old["in_use"] or lease_store.key_in_use(conn, key_id, locking=locking):
                blockers.append("key_must_be_drained")
            for bound_key, model_id in bindings:
                # A model deleted in the same change already removes this binding.
                if bound_key == key_id and model_id not in change.delete_models:
                    identity = {"key_id": key_id, "model_id": model_id}
                    writes.append((llm_key_models, identity, None))
                    differences.append(
                        LlmConfigDifference(
                            resource="binding",
                            **identity,
                            changed_fields=["deleted"],
                            requires_drain=True,
                        )
                    )
            writes.append((llm_keys, {"key_id": key_id}, None))
            differences.append(
                LlmConfigDifference(
                    resource="key",
                    key_id=key_id,
                    changed_fields=["deleted"],
                    requires_drain=True,
                )
            )
        return version, writes, differences, sorted(set(blockers))

    def preview(self, change):
        with self.lock, self.database.transaction() as conn:
            version, _, differences, blockers = self._plan(conn, change, locking=False)
        return LlmConfigPreview(
            version=version,
            applicable=not blockers,
            changes=differences,
            blockers=blockers,
        )

    def apply(self, change):
        with self.lock:
            if self.admission_paused and not self.reload():
                raise RegistryError("registry_reload_required", 503)
            try:
                with self.database.transaction() as conn:
                    version, writes, differences, blockers = self._plan(
                        conn, change, locking=True
                    )
                    if blockers:
                        raise RegistryError(blockers[0], 409)
                    for table, identity, values in writes:
                        where = [table.c[k] == v for k, v in identity.items()]
                        if values is None:
                            if table is llm_key_models:
                                conn.execute(
                                    delete(llm_binding_faults).where(
                                        llm_binding_faults.c.key_id
                                        == identity["key_id"],
                                        llm_binding_faults.c.model_id
                                        == identity["model_id"],
                                    )
                                )
                            if table is llm_models:
                                conn.execute(
                                    delete(llm_binding_faults).where(
                                        llm_binding_faults.c.model_id
                                        == identity["model_id"]
                                    )
                                )
                            if table is llm_keys:
                                conn.execute(
                                    delete(llm_binding_faults).where(
                                        llm_binding_faults.c.key_id
                                        == identity["key_id"]
                                    )
                                )
                            conn.execute(delete(table).where(*where))
                            continue
                        exists = conn.execute(select(table).where(*where)).first()
                        conn.execute(
                            update(table).where(*where).values(**values)
                            if exists
                            else insert(table).values(
                                **values,
                                **{
                                    k: v for k, v in identity.items() if k not in values
                                },
                            )
                        )
                    exists = conn.execute(select(llm_config_state.c.id)).first()
                    conn.execute(
                        update(llm_config_state)
                        .where(llm_config_state.c.id == 1)
                        .values(version=version + 1, updated_at=utcnow())
                        if exists
                        else insert(llm_config_state).values(
                            id=1, version=version + 1, updated_at=utcnow()
                        )
                    )
            except IntegrityError:
                raise RegistryError("configuration_identity_conflict", 409) from None
            except SQLAlchemyError:
                self.admission_paused = True
                self.reload()
                raise RegistryError("configuration_database_unavailable", 503) from None
            if not self.reload():
                raise RegistryError("registry_reload_required", 503)
            return LlmConfigApplied(version=version + 1, status=self.status())
