"""Durable supplier availability, independent of configured enablement/slots."""

import logging

from dispatcher_contracts.model_faults import (
    BindingFaultList,
    BindingFaultView,
    ModelFault,
)
from sqlalchemy import insert, select, update

from agent_dispatcher.llm.leases import locked_row
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import (
    llm_binding_faults as faults,
)
from agent_dispatcher.persistence.tables import (
    llm_key_models as bindings,
)
from agent_dispatcher.persistence.tables import (
    llm_keys as keys,
)


def blocked_bindings(conn, *, key_id=None, locking=False, include_cleared=False):
    query = (
        select(faults)
        .join(keys, keys.c.key_id == faults.c.key_id)
        .join(
            bindings,
            (bindings.c.key_id == faults.c.key_id)
            & (bindings.c.model_id == faults.c.model_id),
        )
        .where(
            faults.c.credential_version == keys.c.credential_version,
            faults.c.binding_revision == bindings.c.binding_revision,
        )
    )
    if not include_cleared:
        query = query.where(faults.c.state == "quota_exhausted")
    if key_id is not None:
        query = query.where(faults.c.key_id == key_id)
    if locking:
        query = query.with_for_update()
    return {
        (r["key_id"], r["model_id"]): dict(r) for r in conn.execute(query).mappings()
    }


def record_quota_fault(conn, claimed, fault: ModelFault):
    """Caller holds Run lock; serialize binding updates on its Key, never I/O."""
    if fault.kind != "quota_exhausted" or not claimed.llm_key_id:
        return False
    key = (
        conn.execute(
            select(keys).where(keys.c.key_id == claimed.llm_key_id).with_for_update()
        )
        .mappings()
        .one()
    )
    lease = locked_row(conn, claimed.run_id, claimed.attempt)
    binding = (
        conn.execute(
            select(bindings)
            .where(
                bindings.c.key_id == lease["key_id"],
                bindings.c.model_id == lease["model_id"],
            )
            .with_for_update()
        )
        .mappings()
        .one_or_none()
    )
    if not binding or (key["credential_version"], binding["binding_revision"]) != (
        lease["credential_version"],
        lease["binding_revision"],
    ):
        return False
    identity = (faults.c.key_id == lease["key_id"]) & (
        faults.c.model_id == lease["model_id"]
    )
    old = (
        conn.execute(select(faults).where(identity).with_for_update())
        .mappings()
        .one_or_none()
    )
    if old and (
        (old["run_id"], old["attempt"]) == (claimed.run_id, claimed.attempt)
        or (old["cleared_at"] and lease["created_at"] <= old["cleared_at"])
    ):
        return False
    now = utcnow()
    values = dict(
        key_id=lease["key_id"],
        model_id=lease["model_id"],
        binding_revision=lease["binding_revision"],
        credential_version=lease["credential_version"],
        state="quota_exhausted",
        state_revision=old["state_revision"] + 1 if old else 1,
        fault_json=fault.model_dump_json(),
        run_id=claimed.run_id,
        attempt=claimed.attempt,
        updated_at=now,
    )
    if old:
        conn.execute(update(faults).where(identity).values(**values))
    else:
        conn.execute(insert(faults).values(**values, created_at=now))
    return True


def binding_fault_views(database):
    with database.connection() as conn:
        rows = blocked_bindings(conn, include_cleared=True).values()
        return BindingFaultList(
            bindings=[
                BindingFaultView(
                    **{k: r[k] for k in BindingFaultView.model_fields if k != "fault"},
                    fault=ModelFault.model_validate_json(r["fault_json"]),
                )
                for r in rows
            ]
        )


def clear_binding_fault(database, key_id, model_id, expected_revision):
    from agent_dispatcher.llm.registry import RegistryError

    with database.transaction() as conn:
        key = (
            conn.execute(select(keys).where(keys.c.key_id == key_id).with_for_update())
            .mappings()
            .first()
        )
        binding = (
            conn.execute(
                select(bindings)
                .where(bindings.c.key_id == key_id, bindings.c.model_id == model_id)
                .with_for_update()
            )
            .mappings()
            .first()
        )
        identity = (faults.c.key_id == key_id) & (faults.c.model_id == model_id)
        old = (
            conn.execute(select(faults).where(identity).with_for_update())
            .mappings()
            .one_or_none()
        )
        if not key or not binding or not old:
            raise RegistryError("binding_fault_not_found", 404)
        if old["state_revision"] != expected_revision or (
            old["credential_version"],
            old["binding_revision"],
        ) != (key["credential_version"], binding["binding_revision"]):
            raise RegistryError("binding_fault_version_conflict", 409)
        now = utcnow()
        conn.execute(
            update(faults)
            .where(identity)
            .values(
                state="available",
                state_revision=old["state_revision"] + 1,
                cleared_at=now,
                updated_at=now,
            )
        )
    logging.getLogger(__name__).info(
        "Admin cleared binding fault key_id=%s model_id=%s revision=%s",
        key_id,
        model_id,
        expected_revision,
    )
