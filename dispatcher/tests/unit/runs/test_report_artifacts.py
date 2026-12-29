import os
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agent_dispatcher.api.routes.runs import create_runs_router
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runtimes.docker.runtime import DockerRuntime


@pytest.mark.parametrize("case", ["binary", "outside", "symlink", "empty", "oversize", "fifo"])
def test_report_file_reader_preserves_bytes_and_enforces_file_boundary(tmp_path, case):
    root = tmp_path / "run"
    root.mkdir()
    outside = tmp_path / "other-run.bin"
    outside.write_bytes(b"foreign")
    target = root / "proof.bin"
    expected = bytes(range(256)) * 1200
    path = "proof.bin"
    if case == "binary":
        target.write_bytes(expected)
    elif case == "outside":
        path = "../other-run.bin"
    elif case == "symlink":
        target.symlink_to(outside)
    elif case == "empty":
        target.write_bytes(b"")
    elif case == "oversize":
        target.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    else:
        os.mkfifo(target)

    def execute(command):
        assert command[3] == RunPaths.for_attempt("project/report/run", 2).work
        # Run the actual container reader against this isolated test directory.
        command[3] = str(root)
        process = subprocess.run(command, capture_output=True, timeout=5)
        return SimpleNamespace(exit_code=process.returncode, output=process.stdout)

    runtime = SimpleNamespace(_container=lambda _: SimpleNamespace(exec_run=execute))
    environment = SimpleNamespace(external_id="container-id")
    if case == "binary":
        assert DockerRuntime.read_work_artifact(runtime, environment, "project/report/run", 2, path) == expected
    else:
        with pytest.raises(ValueError, match="regular"):
            DockerRuntime.read_work_artifact(runtime, environment, "project/report/run", 2, path)


def report(status="running", attempt=1, kind="report", environment="env_report"):
    return SimpleNamespace(
        status=SimpleNamespace(value=status), correlation=SimpleNamespace(task_kind=kind),
        attempts=[SimpleNamespace(attempt=attempt, environment_id=environment)],
    )


@pytest.mark.parametrize("state", ["valid", "wrong_attempt", "investigation", "cancelled", "changed_during_read"])
def test_report_file_http_checks_owner_attempt_and_rechecks_after_read(state):
    service = Mock()
    first = report(attempt=2 if state == "wrong_attempt" else 1,
                   kind="execute" if state == "investigation" else "report",
                   status="cancelled" if state == "cancelled" else "running")
    service.get.side_effect = [first, report(status="cancelled") if state == "changed_during_read" else first]
    runtime = Mock()
    runtime.read_work_artifact.return_value = b"\x00\xfforiginal-bytes"
    dependencies = SimpleNamespace(client_id=lambda: "owner", require_runtime=lambda: runtime)
    app = FastAPI()
    app.include_router(create_runs_router(SimpleNamespace(), service, dependencies))
    with TestClient(app) as client:
        response = client.get("/v1/runs/project/report/run/report-artifact", params={"attempt": 1, "path": "poc.py"})
    service.get.assert_any_call("project/report/run", client_id="owner")
    if state == "valid":
        assert response.status_code == 200
        assert response.content == b"\x00\xfforiginal-bytes"
        assert response.headers["cache-control"] == "no-store"
        runtime.handle.assert_called_once_with("env_report", "owner")
    else:
        assert response.status_code == 409
        if state != "changed_during_read":
            runtime.read_work_artifact.assert_not_called()
