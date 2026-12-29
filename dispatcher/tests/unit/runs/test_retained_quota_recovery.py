"""Retaining a paused workspace must not retain its model concurrency slot."""

import io
import json
import tarfile
from concurrent.futures import ThreadPoolExecutor

import pytest
from requests.exceptions import Timeout
from sqlalchemy import update

from agent_dispatcher.persistence.tables import llm_key_leases
from agent_dispatcher.runtimes.docker.runtime import (
    LABEL_CLIENT,
    LABEL_DEPLOYMENT,
    LABEL_NAMESPACE,
)
from tests.unit.runs.test_destroyed_quota_recovery import occupied, rig  # noqa: F401


def archive(value):
    payload = json.dumps(value).encode()
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tf:
        info = tarfile.TarInfo("marker")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return [output.getvalue()], {}


@pytest.fixture
def retained(rig):  # noqa: F811
    rig.ref.update(
        nonce="a" * 32,
        directory="/tmp/agent-dispatcher-pool/" + "a" * 32,
        identity={"pid": 25, "starttime": "12345", "boot_id": "boot-A"},
    )
    with rig.db.transaction() as conn:
        conn.execute(update(llm_key_leases).where(
            llm_key_leases.c.run_id == rig.claimed.run_id,
        ).values(process_ref=rig.ref))
    rig.attrs = {
        "Id": rig.ref["external_id"],
        "Config": {"Labels": {
            LABEL_NAMESPACE: "ops", LABEL_DEPLOYMENT: rig.cfg.deployment_id,
            LABEL_CLIENT: "cyber-agent",
        }},
        "State": {
            "Status": "exited", "Running": False, "Paused": False,
            "Restarting": False, "Pid": 0,
            "StartedAt": "2026-11-02T00:00:00Z",
            "FinishedAt": "2026-11-02T01:00:00Z",
        },
    }
    rig.client.api.inspect_container.side_effect = None
    rig.client.api.inspect_container.return_value = rig.attrs
    rig.client.containers.get.side_effect = None
    marker = {"nonce": rig.ref["nonce"], "environment": rig.ref["external_id"]}
    rig.marker = marker
    rig.client.containers.get.return_value.get_archive.side_effect = lambda path: archive(
        marker if path.endswith("/prepared") else {**rig.ref["identity"], **marker}
    )
    return rig


def test_exited_single_use_launcher_releases_without_deleting_or_starting(retained):
    assert retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)
    row = retained.service.pool.lease(retained.claimed.run_id, 1)
    assert row["state"] == "released" and occupied(retained) == 0
    assert row["process_ref"]["receipt"]["proof"] == "container_stopped"
    retained.client.containers.get.return_value.remove.assert_not_called()
    retained.client.containers.get.return_value.start.assert_not_called()
    assert not retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)


@pytest.mark.parametrize("status", ["running", "paused", "restarting", "created", "dead"])
def test_other_container_states_keep_slot(retained, status):
    retained.attrs["State"]["Status"] = status
    assert not retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)
    assert occupied(retained) == 1


@pytest.mark.parametrize("change", [
    {"Running": True}, {"Paused": True}, {"Restarting": True}, {"Pid": 42},
    {"FinishedAt": ""},
])
def test_inconsistent_state_is_not_stop_proof(retained, change):
    retained.attrs["State"].update(change)
    assert not retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)
    assert occupied(retained) == 1


@pytest.mark.parametrize("value", [None, {}, {"nonce": "wrong"}, {"pid": 25}])
def test_missing_or_mismatched_launch_fence_keeps_slot(retained, value):
    retained.client.containers.get.return_value.get_archive.side_effect = lambda _: archive(value)
    assert not retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)
    assert occupied(retained) == 1


def test_restart_during_observation_keeps_slot(retained):
    restarted = {**retained.attrs, "State": {**retained.attrs["State"], "StartedAt": "later"}}
    # The destruction fallback also inspects once before the retained proof.
    retained.client.api.inspect_container.side_effect = [retained.attrs, retained.attrs, restarted]
    assert not retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)
    assert occupied(retained) == 1


def test_unavailable_archive_keeps_slot(retained):
    retained.client.containers.get.return_value.get_archive.side_effect = Timeout("offline")
    assert not retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)
    assert occupied(retained) == 1


def test_wrong_namespace_and_missing_identity_keep_slot(retained):
    retained.attrs["Config"]["Labels"][LABEL_NAMESPACE] = "foreign"
    assert not retained.executor.confirm_lease_stop(retained.claimed.run_id, 1)
    assert occupied(retained) == 1
    retained.attrs["Config"]["Labels"][LABEL_NAMESPACE] = "ops"
    retained.ref.pop("identity")
    assert retained.runtime.confirm_environment_stopped(retained.ref) is None


def test_concurrent_retained_recovery_releases_once(retained):
    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(
            lambda _: retained.executor.confirm_lease_stop(retained.claimed.run_id, 1),
            range(12),
        ))
    assert outcomes.count(True) == 1
    assert occupied(retained) == 0
