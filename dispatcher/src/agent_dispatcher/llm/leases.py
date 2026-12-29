"""LLM lease persistence, stop fences and quota release within explicit boundaries."""

import logging
import os
import socket
import sys
import uuid
from contextlib import closing
from pathlib import Path

from sqlalchemy import func, insert, or_, select, update

from agent_dispatcher.llm.errors import PoolConfigError
from agent_dispatcher.persistence import agent_runs
from agent_dispatcher.persistence.scope import run_scope
from agent_dispatcher.persistence.tables import llm_key_leases, llm_key_models, llm_keys
from agent_dispatcher.runs import rows as run_rows
from agent_dispatcher.runs.rows import DispatcherStateError


def reserve(conn, run_id, attempt, route, key_id, expires, *, key, clock):
    # Caller holds the Run/Key locks and has rechecked binding availability.
    count = conn.execute(
        select(func.count())
        .select_from(llm_key_leases)
        .where(llm_key_leases.c.key_id == key_id, llm_key_leases.c.state != "released")
    ).scalar_one()
    if count != key["in_use"]:
        logging.getLogger(__name__).error(
            "LLM Key occupancy mismatch; allocation refused key_id=%s", key_id
        )
        return False
    binding = next(b for b in route["bindings"] if b["key_id"] == key_id)
    # The Key lock fences allocation against concurrent binding deletion/recreation.
    current = (
        conn.execute(
            select(llm_key_models)
            .where(
                llm_key_models.c.key_id == key_id,
                llm_key_models.c.model_id == route["model_id"],
            )
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if (
        not current
        or not current["enabled"]
        or current["binding_revision"] != binding["binding_revision"]
        or current["upstream_model"] != binding["upstream_model"]
    ):
        return False
    pinned = session_upstream(conn, run_id, route["model_id"])
    if pinned is not None and pinned != binding["upstream_model"]:
        return False
    now = clock()
    changed = conn.execute(
        update(llm_keys)
        .where(
            llm_keys.c.key_id == key_id,
            llm_keys.c.enabled == 1,
            llm_keys.c.in_use < llm_keys.c.concurrency_limit,
        )
        .values(in_use=llm_keys.c.in_use + 1, last_allocated_at=now)
    ).rowcount
    if not changed:
        return False
    conn.execute(
        insert(llm_key_leases).values(
            run_id=run_id,
            attempt=attempt,
            key_id=key_id,
            model_id=route["model_id"],
            upstream_model=binding["upstream_model"],
            binding_revision=binding["binding_revision"],
            credential_version=key["credential_version"],
            state="reserved",
            lease_expires_at=expires,
            created_at=now,
        )
    )
    return True


def direct_scope(namespace):
    """Direct HTTP ownership is explicit metadata, never inferred from a Run."""
    ref = llm_key_leases.c.process_ref
    return (ref["kind"].as_string() == "direct-http-v1") & (
        ref["namespace"].as_string() == namespace
    )


def release_direct(conn, identity, namespace, *, orphan, clock):
    row = lock_lease(conn, identity, 1)
    if not row or row["state"] == "released":
        return False
    ref = row["process_ref"] or {}
    if ref.get("kind") != "direct-http-v1" or ref.get("namespace") != namespace:
        return False
    if orphan:
        if row["lease_expires_at"] > clock() or not direct_owner_dead(ref):
            return False
    elif ref.get("pid") != os.getpid() or ref.get("host") != socket.gethostname():
        return False
    changed = conn.execute(
        update(llm_keys)
        .where(
            llm_keys.c.key_id == row["key_id"],
            llm_keys.c.in_use > 0,
        )
        .values(in_use=llm_keys.c.in_use - 1)
    ).rowcount
    if changed != 1:
        raise RuntimeError("LLM quota counter inconsistent")
    conn.execute(
        update(llm_key_leases)
        .where(
            llm_key_leases.c.run_id == identity,
            llm_key_leases.c.attempt == 1,
        )
        .values(state="released", released_at=clock())
    )
    return True


def direct_pid_scope():
    if sys.platform != "linux":
        return "host"
    try:
        return os.readlink("/proc/self/ns/pid")
    except OSError:
        return None


def direct_owner_dead(ref):
    backend = ref.get("backend_identity")
    external_id = ref.get("owner_external_id")
    if (isinstance(backend, dict) and backend.get("kind") == "docker"
            and backend.get("daemon_id") and isinstance(external_id, str)
            and len(external_id) == 64 and all(c in "0123456789abcdef" for c in external_id)):
        import docker
        from docker.errors import NotFound

        try:
            with closing(docker.from_env()) as client:
                if client.info().get("ID") != backend["daemon_id"]:
                    return False
                try:
                    client.api.inspect_container(external_id)
                except NotFound:
                    return client.info().get("ID") == backend["daemon_id"]
        except Exception:
            return False
    if (
        ref.get("host") != socket.gethostname()
        or ref.get("host_node") != str(uuid.getnode())
        or not ref.get("pid_scope")
        or ref["pid_scope"] != direct_pid_scope()
        or type(ref.get("pid")) is not int
        or ref["pid"] <= 0
    ):
        return False
    try:
        os.kill(ref["pid"], 0)
    except ProcessLookupError:
        return True
    except OSError:
        pass
    identity = ref.get("process_identity")
    if (isinstance(identity, dict) and all(
            isinstance(identity.get(key), str) and identity[key]
            for key in ("starttime", "boot_id")
    )):
        current = direct_process_identity(ref["pid"])
        return (isinstance(current, dict) and all(
            isinstance(current.get(key), str) and current[key]
            for key in ("starttime", "boot_id")
        ) and any(current[key] != identity[key] for key in ("starttime", "boot_id")))
    return False


def direct_process_identity(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return {"starttime": stat[19], "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    except (OSError, IndexError):
        return None


def direct_owner_binding():
    result = {"process_identity": direct_process_identity(os.getpid())}
    host = socket.gethostname()
    if sys.platform != "linux" or len(host) != 12 or any(c not in "0123456789abcdef" for c in host):
        return result
    import docker

    try:
        with closing(docker.from_env()) as client:
            attrs = client.api.inspect_container(host)
            external_id = attrs.get("Id", "")
            daemon_id = client.info().get("ID")
            if (len(external_id) == 64 and external_id.startswith(host)
                    and attrs.get("Config", {}).get("Hostname") == host and daemon_id):
                result.update(owner_external_id=external_id, backend_identity={"kind": "docker", "daemon_id": daemon_id})
    except Exception:
        pass  # Non-Docker deployments still use exact host/PID ownership.
    return result


def unreleased(conn, run_id):
    return (
        conn.execute(
            select(llm_key_leases.c.attempt)
            .where(
                llm_key_leases.c.run_id == run_id,
                llm_key_leases.c.state != "released",
            )
            .limit(1)
        ).first()
        is not None
    )


def get(database, namespace, run_id, attempt):
    with database.connection() as conn:
        row = (
            conn.execute(
                select(llm_key_leases).where(
                    run_scope(namespace, llm_key_leases.c.run_id),
                    llm_key_leases.c.run_id == run_id,
                    llm_key_leases.c.attempt == attempt,
                )
            )
            .mappings()
            .first()
        )
        return dict(row) if row else None


def mutate(database, namespace, run_id, attempt, change):
    with database.transaction() as conn:
        if not run_rows.lock_run_id(conn, run_id, namespace):
            raise PoolConfigError("Run does not belong to this namespace")
        row = lock_lease(conn, run_id, attempt)
        if not row or row["state"] == "released":
            return False
        return change(conn, row)


def lock_lease(conn, run_id, attempt):
    """Caller holds the Run lock; lock Key before the current Lease read."""
    key_id = conn.execute(
        select(llm_key_leases.c.key_id).where(
            llm_key_leases.c.run_id == run_id,
            llm_key_leases.c.attempt == attempt,
        )
    ).scalar_one_or_none()
    if key_id is None:
        return None
    conn.execute(
        select(llm_keys).where(llm_keys.c.key_id == key_id).with_for_update()
    ).first()
    return locked_row(conn, run_id, attempt)


def mark_process(database, namespace, claimed, environment_id, ref, *, clock):
    def change(conn, row):
        # Closing the lease fences all future process launches before recovery.
        status = conn.execute(
            select(agent_runs.c.status).where(agent_runs.c.id == claimed.run_id)
        ).scalar_one()
        if (
            status not in {"provisioning", "running", "waiting_approval"}
            or row["state"] not in {"reserved", "running"}
            or row["lease_expires_at"] <= clock()
        ):
            return False
        conn.execute(
            update(llm_key_leases)
            .where(
                llm_key_leases.c.run_id == claimed.run_id,
                llm_key_leases.c.attempt == claimed.attempt,
            )
            .values(environment_id=environment_id, process_ref=ref, state="running")
        )
        return True

    return mutate(database, namespace, claimed.run_id, claimed.attempt, change)


def close_launches(database, namespace, run_id, attempt, *, recovery, clock):
    def change(conn, row):
        if recovery:
            now = clock()
            status = conn.execute(
                select(agent_runs.c.status)
                .where(agent_runs.c.id == run_id)
                .with_for_update()
            ).scalar_one()
            if row["lease_expires_at"] > now and (
                row["state"] == "uncertain"
                or status
                not in {"cancelled", "failed", "succeeded", "yielded", "retry_wait"}
            ):
                return False
        conn.execute(
            update(llm_key_leases)
            .where(
                llm_key_leases.c.run_id == run_id,
                llm_key_leases.c.attempt == attempt,
            )
            .values(state="releasing")
        )
        return dict(row)

    return mutate(database, namespace, run_id, attempt, change)


def stopped(database, namespace, run_id, attempt, *, confirmed, receipt, error, clock):
    def change(conn, row):
        if row["state"] not in {"releasing", "uncertain"}:
            return False
        if confirmed:
            changed = conn.execute(
                update(llm_keys)
                .where(
                    llm_keys.c.key_id == row["key_id"],
                    llm_keys.c.in_use > 0,
                )
                .values(in_use=llm_keys.c.in_use - 1)
            ).rowcount
            if changed != 1:
                raise RuntimeError("LLM quota counter inconsistent")
        values = dict(
            state="released" if confirmed else "uncertain",
            released_at=clock() if confirmed else None,
        )
        if row["process_ref"]:
            ref = dict(row["process_ref"])
            if confirmed and receipt:
                ref["receipt"] = receipt
                ref.pop("last_stop_error", None)
            elif error:
                ref["last_stop_error"] = {
                    "reason": error[:128],
                    "observed_at": clock().isoformat(),
                }
            values["process_ref"] = ref
        conn.execute(
            update(llm_key_leases)
            .where(
                llm_key_leases.c.run_id == run_id,
                llm_key_leases.c.attempt == attempt,
            )
            .values(**values)
        )
        return confirmed

    return mutate(database, namespace, run_id, attempt, change)


def set_direct_owner(conn, identity, ref):
    conn.execute(
        update(llm_key_leases)
        .where(
            llm_key_leases.c.run_id == identity,
            llm_key_leases.c.attempt == 1,
        )
        .values(state="running", process_ref=ref)
    )


def expired_direct(conn, namespace, now):
    return (
        conn.execute(
            select(llm_key_leases.c.run_id).where(
                direct_scope(namespace),
                llm_key_leases.c.state != "released",
                llm_key_leases.c.lease_expires_at <= now,
            )
        )
        .scalars()
        .all()
    )


def occupancy(conn):
    return dict(
        conn.execute(
            select(llm_key_leases.c.key_id, func.count())
            .where(
                llm_key_leases.c.state != "released",
            )
            .group_by(llm_key_leases.c.key_id)
        ).all()
    )


def session_upstream(conn, run_id, model_id):
    """Upstream model this Run's pool session last used on ``model_id``.

    A session that continues on the same model stays on that upstream model;
    ``None`` means no pin (fresh session, or its last lease was another model)."""
    origin = conn.execute(
        select(agent_runs.c.llm_session_origin).where(agent_runs.c.id == run_id)
    ).scalar_one_or_none()
    if not origin:
        return None
    prior = conn.execute(
        select(llm_key_leases.c.model_id, llm_key_leases.c.upstream_model)
        .join(agent_runs, agent_runs.c.id == llm_key_leases.c.run_id)
        .where(agent_runs.c.llm_session_origin == origin)
        .order_by(llm_key_leases.c.created_at.desc())
        .limit(1)
    ).first()
    if prior is None or prior.model_id != model_id:
        return None
    return prior.upstream_model


def session_keys(conn, run_id, route, keys):
    """Keep only the Keys ``reserve`` can allocate to this Run's session."""
    pinned = session_upstream(conn, run_id, route["model_id"])
    if pinned is None:
        return list(keys)
    upstream = {b["key_id"]: b["upstream_model"] for b in route["bindings"]}
    return [key for key in keys if upstream.get(key) == pinned]


def last_upstream(conn, run_id):
    return conn.execute(
        select(llm_key_leases.c.upstream_model)
        .where(
            llm_key_leases.c.run_id == run_id,
        )
        .order_by(llm_key_leases.c.attempt.desc())
        .limit(1)
    ).scalar_one_or_none()


def session_busy(conn, origin):
    return conn.execute(
        select(llm_key_leases.c.run_id)
        .join(
            agent_runs,
            agent_runs.c.id == llm_key_leases.c.run_id,
        )
        .where(
            agent_runs.c.llm_session_origin == origin,
            llm_key_leases.c.state != "released",
        )
        .limit(1)
    ).first()


def renew(conn, run_id, attempt, expires):
    row = lock_lease(conn, run_id, attempt)
    if not row or row["state"] not in {"reserved", "running"}:
        raise DispatcherStateError("LLM lease is no longer active")
    conn.execute(
        update(llm_key_leases)
        .where(
            llm_key_leases.c.run_id == run_id,
            llm_key_leases.c.attempt == attempt,
        )
        .values(lease_expires_at=expires)
    )


def persist_process(database, namespace, run_id, attempt, ref):
    def change(conn, row):
        if (row["process_ref"] or {}).get("nonce") == ref["nonce"]:
            conn.execute(
                update(llm_key_leases)
                .where(
                    llm_key_leases.c.run_id == run_id,
                    llm_key_leases.c.attempt == attempt,
                )
                .values(process_ref=ref)
            )

    return mutate(database, namespace, run_id, attempt, change)


def recovery_candidates(database, namespace, now):
    with database.connection() as conn:
        return (
            conn.execute(
                select(llm_key_leases)
                .join(
                    agent_runs,
                    agent_runs.c.id == llm_key_leases.c.run_id,
                )
                .where(
                    agent_runs.c.namespace == namespace,
                    llm_key_leases.c.state != "released",
                    or_(
                        llm_key_leases.c.lease_expires_at <= now,
                        agent_runs.c.status.in_(
                            [
                                "cancelled",
                                "failed",
                                "succeeded",
                                "yielded",
                                "retry_wait",
                            ]
                        ),
                    ),
                )
                .order_by(llm_key_leases.c.lease_expires_at)
                .limit(64)
            )
            .mappings()
            .all()
        )


def defer_uncertain(database, namespace, run_id, attempt, expires):
    def change(conn, row):
        if row["state"] == "uncertain":
            conn.execute(
                update(llm_key_leases)
                .where(
                    llm_key_leases.c.run_id == run_id,
                    llm_key_leases.c.attempt == attempt,
                )
                .values(lease_expires_at=expires)
            )

    return mutate(database, namespace, run_id, attempt, change)


def list_leases(
    database, namespace, *, state=None, key_id=None, model_id=None, limit=100
):
    query = select(llm_key_leases).where(
        or_(run_scope(namespace, llm_key_leases.c.run_id), direct_scope(namespace))
    )
    for column, value in [
        (llm_key_leases.c.state, state),
        (llm_key_leases.c.key_id, key_id),
        (llm_key_leases.c.model_id, model_id),
    ]:
        if value is not None:
            query = query.where(column == value)
    with database.connection() as conn:
        return (
            conn.execute(
                query.order_by(llm_key_leases.c.run_id, llm_key_leases.c.attempt).limit(
                    limit
                )
            )
            .mappings()
            .all()
        )


def binding_in_use(conn, key_id, model_id, *, locking=False):
    query = (
        select(llm_key_leases.c.run_id)
        .where(
            llm_key_leases.c.key_id == key_id,
            llm_key_leases.c.model_id == model_id,
            llm_key_leases.c.state != "released",
        )
        .limit(1)
    )
    if locking:
        query = query.with_for_update()
    return conn.execute(query).first() is not None


def key_in_use(conn, key_id, *, locking=False):
    query = (
        select(llm_key_leases.c.run_id)
        .where(
            llm_key_leases.c.key_id == key_id,
            llm_key_leases.c.state != "released",
        )
        .limit(1)
    )
    if locking:
        query = query.with_for_update()
    return conn.execute(query).first() is not None


def model_in_use(conn, model_id):
    return (
        conn.execute(
            select(llm_key_leases.c.run_id)
            .where(
                llm_key_leases.c.model_id == model_id,
                llm_key_leases.c.state != "released",
            )
            .limit(1)
        ).first()
        is not None
    )


def locked_row(conn, run_id, attempt):
    # Caller already holds the Run and Key locks, including binding fault recording.
    return (
        conn.execute(
            select(llm_key_leases)
            .where(
                llm_key_leases.c.run_id == run_id,
                llm_key_leases.c.attempt == attempt,
            )
            .with_for_update()
        )
        .mappings()
        .one()
    )


def lock_reservation_key(conn, key_id):
    return (
        conn.execute(
            select(llm_keys).where(llm_keys.c.key_id == key_id).with_for_update()
        )
        .mappings()
        .one()
    )
