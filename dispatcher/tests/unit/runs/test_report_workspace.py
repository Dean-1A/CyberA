from types import SimpleNamespace

import pytest
from dispatcher_contracts import canonical_sha256
from docker.errors import NotFound
from sqlalchemy import update

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.persistence import environments
from agent_dispatcher.runtimes.docker.runtime import (
    LABEL_CLIENT,
    LABEL_DEPLOYMENT,
    LABEL_MANAGED,
    LABEL_NAMESPACE,
    LABEL_SPEC_HASH,
)
from tests.unit.runs.test_destroyed_quota_recovery import rig  # noqa: F401


def test_report_pi_only_exposes_material_and_read_only_local_tools(run_spec):
    spec = run_spec.model_copy(update={
        "correlation": run_spec.correlation.model_copy(update={"task_kind": "report"}),
        "live_tools": [SimpleNamespace(name="report_material")],
    })
    env = PiDriver().run_env(spec, {})
    names = set(env["AGENT_DISPATCHER_PI_TOOLS"].split(","))
    assert {"read", "grep", "find", "ls", "report_material"} <= names
    assert not ({"bash", "write", "edit", "browser_login", "record_fact"} & names)
    assert any(name.startswith("mcp__agent_dispatcher__") for name in names)


def test_reproduction_tools_require_frozen_report_permission(run_spec):
    spec = run_spec.model_copy(update={
        "correlation": run_spec.correlation.model_copy(update={
            "task_kind": "report", "labels": {"report_reproduction": "allowed"},
        }),
    })
    names = set(PiDriver().run_env(spec, {})["AGENT_DISPATCHER_PI_TOOLS"].split(","))
    assert {"read", "grep", "find", "ls", "bash", "write", "edit"} <= names
    assert "browser_login" not in names



def prepare(rig):  # noqa: F811
    spec = rig.claimed.spec.runtime
    with rig.db.transaction() as conn:
        conn.execute(update(environments).where(environments.c.id == "env").values(
            environment_key_sha256=rig.runtime.key_hash("cyber-agent", spec.environment_key),
            spec_sha256=canonical_sha256(spec), state="stopped",
        ))
    rig.client.containers.get.side_effect = None
    container = rig.client.containers.get.return_value
    container.id = rig.ref["external_id"]
    container.status = "exited"
    container.attrs = {"Config": {"Labels": {
        LABEL_MANAGED: "true", LABEL_NAMESPACE: "ops", LABEL_CLIENT: "cyber-agent",
        LABEL_DEPLOYMENT: rig.cfg.deployment_id, LABEL_SPEC_HASH: canonical_sha256(spec),
    }}}
    container.start.side_effect = lambda: setattr(container, "status", "running")
    return spec, container


def test_report_restarts_exact_container_without_reinitializing_files(rig):  # noqa: F811
    spec, container = prepare(rig)
    handle = rig.runtime.reuse("cyber-agent", spec, "env", rig.ref["external_id"])
    assert handle.external_id == rig.ref["external_id"]
    container.start.assert_called_once()
    container.remove.assert_not_called()
    container.put_archive.assert_not_called()
    rig.client.containers.run.assert_not_called()


def test_report_missing_container_does_not_create_empty_replacement(rig):  # noqa: F811
    spec, _ = prepare(rig)
    rig.client.containers.get.side_effect = NotFound("deleted")
    with pytest.raises(LookupError, match="unavailable"):
        rig.runtime.reuse("cyber-agent", spec, "env", rig.ref["external_id"])
    rig.client.containers.run.assert_not_called()


def test_report_changed_runtime_never_deletes_original_container(rig):  # noqa: F811
    spec, container = prepare(rig)
    changed = spec.model_copy(update={"environment_key": "another-project"})
    with pytest.raises(LookupError, match="identity"):
        rig.runtime.reuse("cyber-agent", changed, "env", rig.ref["external_id"])
    container.remove.assert_not_called()
    container.start.assert_not_called()


def test_read_work_artifact_scopes_strictly_to_run_workdir(rig):  # noqa: F811
    _, container = prepare(rig)
    handle = SimpleNamespace(id="env", external_id=rig.ref["external_id"])
    captured = []

    def fake_exec(cmd):
        captured.append(cmd)
        return SimpleNamespace(exit_code=0, output=b"\x00\x01evidence-bytes")

    container.exec_run.side_effect = fake_exec
    data = rig.runtime.read_work_artifact(handle, "proj/execute/i001", 1, "inputs/request.bin")
    assert data == b"\x00\x01evidence-bytes"
    assert len(captured) == 1
    script = captured[0][2]
    assert "target.is_relative_to(root)" in script
    assert captured[0][3].endswith("/work")
    assert captured[0][4] == "inputs/request.bin"

    container.exec_run.side_effect = lambda cmd: SimpleNamespace(exit_code=2, output=b"")
    with pytest.raises(ValueError, match="work directory"):
        rig.runtime.read_work_artifact(handle, "proj/execute/i001", 1, "../escape")
