import io
import os
import shlex
import subprocess
import tarfile
from types import SimpleNamespace

import pytest
from dispatcher_contracts import AgentRunSpecV1, canonical_sha256

from agent_dispatcher.runtimes import workspace as module


def test_archive_run_and_environment_hashes_remain_stable(run_spec):
    # The wire shape including every default field; revision serializes as null.
    payload = run_spec.model_dump(mode="json")
    payload["runtime"]["workspace"] = {
        "identity": "https://archive.test/a.tgz",
        "source_url": "https://archive.test/a.tgz",
        "revision": None,
    }
    parsed = AgentRunSpecV1.model_validate(payload)
    assert parsed.model_dump(mode="json") == payload
    assert canonical_sha256(parsed) == canonical_sha256(payload)
    assert canonical_sha256(parsed.runtime) == canonical_sha256(payload["runtime"])


@pytest.mark.parametrize(
    "curl_exit,valid_tar,success",
    [(0, True, True), (22, True, False), (0, False, False)],
)
def test_streamed_gzip_requires_both_pipeline_commands(
    tmp_path, monkeypatch, curl_exit, valid_tar, success
):
    destination = tmp_path / "home"
    destination.mkdir()
    marker = tmp_path / "identity"
    archive = tmp_path / "material.tgz"
    with tarfile.open(archive, "w:gz") as output:
        member = tarfile.TarInfo("material.txt")
        member.size = 5
        output.addfile(member, io.BytesIO(b"hello"))
    if not valid_tar:
        archive.write_bytes(b"not gzip")
    # A producer can emit a completely valid tar yet fail at transport EOF.
    # Without pipefail this case incorrectly writes the success marker.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    curl = bin_dir / "curl"
    curl.write_text(f"#!/bin/sh\ncat {shlex.quote(str(archive))}\nexit {curl_exit}\n")
    curl.chmod(0o700)
    monkeypatch.setattr(module, "WORKSPACE_MARKER", shlex.quote(str(marker)))
    spec = SimpleNamespace(
        source_url="https://example.test/archive?a='x'",
        identity="identity ' with spaces",
    )
    command = module.workspace_fetch_command(spec).replace(
        "/home/user", str(destination)
    )
    assert "agent-workspace.tgz" not in command
    result = subprocess.run(
        command,
        shell=True,
        env={**os.environ, "PATH": str(bin_dir) + ":" + os.environ["PATH"]},
        capture_output=True,
    )
    assert (result.returncode == 0) is success
    assert marker.exists() is success
    if success:
        assert marker.read_text() == spec.identity
        assert (destination / "material.txt").read_bytes() == b"hello"


def test_missing_source_rejected():
    with pytest.raises(RuntimeError, match="source_url"):
        module.workspace_fetch_command(SimpleNamespace(source_url=None))
