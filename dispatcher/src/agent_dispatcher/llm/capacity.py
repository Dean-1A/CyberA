from __future__ import annotations

from datetime import timedelta, timezone

from dispatcher_contracts import LlmCapacity
from dispatcher_contracts.registry import LlmModelDirectory, LlmModelDirectoryEntry
from sqlalchemy import select

from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.llm.binding_faults import blocked_bindings
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import llm_keys


def authorized_combinations(pool, client_id):
    client = pool.config.clients[client_id]
    for name, worker in pool.config.worker_profiles.items():
        if client.worker_profiles is not None and name not in client.worker_profiles:
            continue
        for runtime in pool.runtime_profiles(name):
            if (
                client.runtime_profiles is not None
                and runtime not in client.runtime_profiles
            ):
                continue
            for model in pool.registry.snapshot.models.values():
                if client.llm_models is None or model["model_id"] in client.llm_models:
                    yield name, runtime, model


def capacity(pool, client_id: str) -> LlmCapacity:
    now = utcnow().replace(tzinfo=timezone.utc)
    with pool.lock, pool.database.connection() as conn:
        snapshot = pool.registry.snapshot
        keys = {r["key_id"]: r for r in conn.execute(select(llm_keys)).mappings()}
        counts = lease_store.occupancy(conn)
        ready = pool.registry.status().ready
        combinations = list(authorized_combinations(pool, client_id))
        visible = {m["model_id"] for _, _, m in combinations}
        by_model = {m: {k for k, mid in snapshot.bindings if mid == m} for m in visible}
        blocked = blocked_bindings(conn)
        active = {
            m: {
                k
                for (k, mid), b in snapshot.bindings.items()
                if mid == m
                and b["enabled"]
                and snapshot.models[m]["enabled"]
                and (k, mid) not in blocked
            }
            for m in visible
        }

        def bounds(ids, enabled):
            eligible = {k for k in enabled if keys[k]["enabled"]}
            total = sum(keys[k]["concurrency_limit"] for k in eligible)
            used = sum(keys[k]["in_use"] for k in ids)
            free = (
                sum(
                    max(0, keys[k]["concurrency_limit"] - keys[k]["in_use"])
                    for k in eligible
                    if keys[k]["in_use"] == counts.get(k, 0)
                )
                if ready
                else 0
            )
            return dict(
                key_capacity=total,
                key_in_use=used,
                key_available=free,
                effective_capacity=total,
                effective_available=free,
            )

        models = [
            dict(
                llm_model_id=m,
                api=snapshot.models[m]["api"],
                **bounds(by_model[m], active[m]),
            )
            for m in sorted(visible)
        ]
        profiles = [
            dict(
                worker_profile=w,
                runtime_kind=pool.config.runtime_profiles[r].backend,
                runtime_profile=r,
                llm_model_id=m["model_id"],
                api=m["api"],
                input_context_budget=m["context_window"] - m["max_tokens"],
                **bounds(by_model[m["model_id"]], active[m["model_id"]]),
            )
            for w, r, m in combinations
        ]
        ids = set().union(*by_model.values()) if by_model else set()
        enabled = set().union(*active.values()) if active else set()
        return LlmCapacity(
            config_version=snapshot.version,
            ready=ready and bool(visible),
            snapshot_at=now,
            valid_until=now + timedelta(seconds=15),
            models=models,
            profiles=profiles,
            **bounds(ids, enabled),
        )


def directory(pool, client_id):
    with pool.lock:
        cap = capacity(pool, client_id)
        availability = {
            (p.worker_profile, p.runtime_profile, p.llm_model_id): p.effective_available
            > 0
            for p in cap.profiles
        }
        return LlmModelDirectory(
            version=cap.config_version,
            ready=cap.ready,
            models=[
                LlmModelDirectoryEntry(
                    llm_model_id=m["model_id"],
                    worker_profile=w,
                    runtime_kind=pool.config.runtime_profiles[r].backend,
                    runtime_profile=r,
                    available=availability[w, r, m["model_id"]],
                    **{
                        k: m[k]
                        for k in (
                            "display_name",
                            "api",
                            "context_window",
                            "max_tokens",
                            "thinking",
                            "model_revision",
                        )
                    },
                )
                for w, r, m in authorized_combinations(pool, client_id)
                if m["enabled"]
            ],
        )
