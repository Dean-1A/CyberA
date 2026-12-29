"""Offline regressions for the additive dispatcher synchronization."""

import io
import json
import os
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.config import WorkerProfileConfig
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runtimes import pool_launcher
from agent_dispatcher.runtimes.docker.runtime import DockerRuntime
from agent_dispatcher.runtimes.pool_process import (
    PoolProcessController,
    PoolSessionError,
)


@pytest.mark.parametrize("user", ["kali", "1000", "1000:1001", "kali:workers"])
@pytest.mark.parametrize(
    ("path", "target"),
    [
        ("/tmp/agent-dispatcher/runs/a/prompt", "/tmp/agent-dispatcher/runs/a"),
        ("/tmp/agent-dispatcher-other/a/prompt", "/tmp/agent-dispatcher-other/a"),
        ("/tmp/prompt", "/tmp/prompt"),
        ("/opt/agent-dispatcher/provider.ts", "/opt/agent-dispatcher"),
    ],
)
def test_worker_ownership_preserves_user_and_path_boundary(user, path, target):
    container = Mock()
    container.attrs = {"Config": {"User": user}}
    container.put_archive.return_value = True
    container.exec_run.return_value = SimpleNamespace(exit_code=0)
    runtime = object.__new__(DockerRuntime)
    runtime._container = Mock(return_value=container)
    runtime.write_text(SimpleNamespace(external_id="container"), path, "hello")
    container.exec_run.assert_called_once_with(
        ["chown", "-R", "--", user, target], user="root"
    )


@pytest.mark.parametrize("user", ["", "root", "0", "root:root", "0:1000"])
def test_root_worker_needs_no_ownership_repair(user):
    container = Mock()
    container.attrs = {"Config": {"User": user}}
    container.put_archive.return_value = True
    runtime = object.__new__(DockerRuntime)
    runtime._container = Mock(return_value=container)
    runtime.write_text(SimpleNamespace(external_id="container"), "/tmp/value", "hello")
    container.exec_run.assert_not_called()


def test_worker_ownership_failure_is_not_silently_ignored():
    container = Mock()
    container.attrs = {"Config": {"User": "1000:1001"}}
    container.put_archive.return_value = True
    container.exec_run.return_value = SimpleNamespace(exit_code=1, output=b"secret")
    runtime = object.__new__(DockerRuntime)
    runtime._container = Mock(return_value=container)
    with pytest.raises(RuntimeError, match="worker file ownership") as raised:
        runtime.write_text(SimpleNamespace(external_id="container"), "/tmp/value", "hello")
    assert "secret" not in str(raised.value)


def test_archive_contains_only_file_without_ancestor_metadata():
    _, payload = DockerRuntime._text_archive("/tmp/work/tmp/value", "hello")
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        assert archive.getnames() == ["tmp/work/tmp/value"]
        member = archive.getmember("tmp/work/tmp/value")
        assert member.isfile() and member.mode == 0o644
        assert archive.extractfile(member).read() == b"hello"


def test_search_token_stays_in_the_environment():
    profile = WorkerProfileConfig(
        driver="pi",
        runtime_profiles=["local"],
        env={
            "PI_MODEL": "dummy-model",
            "PI_AGENT_DIR_SEED": "/tmp/pi-agent-home/.pi/agent",
            "PI_WEB_SEARCH_TOKEN": "never-persist-this",
        },
    )
    paths = RunPaths.for_attempt("run-a", 1)
    prepared = PiDriver().prepare_execute(profile, paths, run_id="run-a", session_id=None)
    # The provider registers search for the session; nothing is written for it.
    assert prepared.files == {}
    assert prepared.env["PI_CODING_AGENT_DIR"] == f"{paths.home}/.pi/agent"
    assert "never-persist-this" not in prepared.command[-1]


@pytest.mark.parametrize("version,accepted", [("1.4.0", True), ("0.84.2", False)])
def test_pool_accepts_only_the_pinned_pi(monkeypatch, tmp_path, version, accepted):
    monkeypatch.setattr(pool_launcher, "probe", lambda: None)
    monkeypatch.setattr(pool_launcher.subprocess, "check_output", lambda *a, **kw: version)
    home = tmp_path / "home"
    home.mkdir()
    path = home / "session.jsonl"
    cwd = tmp_path / "work"
    path.write_text(json.dumps({"type": "session", "version": 3, "id": "session-a", "cwd": str(cwd)}) + "\n")
    result = pool_launcher.prepare_session(
        path, "session-a", "env-a", {"home": str(home), "cwd": str(cwd), "allow_create": False}
    )
    assert result == (
        {"id": "session-a", "path": str(path), "environment": "env-a"}
        if accepted
        else {"error": "pool_pi_version_unsupported"}
    )


def _controller_result(returncode, stdout, stderr):
    runtime = Mock()
    runtime.start_process.return_value.finish.return_value = SimpleNamespace(
        returncode=returncode, stdout=stdout, stderr=stderr
    )
    return PoolProcessController(runtime)


def test_pool_control_diagnostics_do_not_echo_process_secrets():
    controller = _controller_result(126, "secret-stdout", "secret-stderr")
    with pytest.raises(RuntimeError, match="rc=126") as raised:
        controller.call(Mock(), {"directory": "/tmp/process", "nonce": "n", "external_id": "e"}, "prepare")
    assert "secret" not in str(raised.value)


@pytest.mark.parametrize("stdout", ['{"error":"secret-json"}', '["secret-json"]', 'not-json-secret'])
def test_pool_session_diagnostics_are_structural_only(stdout):
    controller = _controller_result(0, stdout, "secret-stderr")
    with pytest.raises(PoolSessionError, match="pool_session_preflight_unavailable") as raised:
        controller.prepare_session(
            SimpleNamespace(external_id="e"),
            {"home": "/tmp/home", "cwd": "/tmp/work", "initialized": True, "path": "/tmp/home/session", "id": "s"},
        )
    assert "secret" not in str(raised.value)
    assert "response_type" in str(raised.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX shell required")
def test_seeded_runs_get_private_agent_dirs_with_their_own_rules(tmp_path):
    # Runs sharing one environment must not overwrite each other's AGENTS.md.
    seed = tmp_path / "seed"
    (seed / "extensions").mkdir(parents=True)
    (seed / "settings.json").write_text('{"packages": ["pi-mcp-adapter"]}')
    (seed / "AGENTS.md").write_text("image default rules")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "pi").write_text('#!/bin/sh\ncat "$PI_CODING_AGENT_DIR/AGENTS.md"\n')
    (fake / "pi").chmod(0o755)
    outputs = []
    for run in ("run-a", "run-b"):
        home = tmp_path / run / "home"
        paths = RunPaths(
            root=str(tmp_path / run),
            home=str(home),
            work=str(tmp_path / run / "work"),
            prompt=str(tmp_path / run / "prompt.md"),
            tools=str(tmp_path / run / "tools.json"),
            result=str(tmp_path / run / "result.json"),
            mcp=str(tmp_path / run / "mcp.json"),
        )
        Path(paths.prompt).parent.mkdir(parents=True)
        Path(paths.prompt).write_text("go")
        prepared = PiDriver().prepare_execute(
            WorkerProfileConfig(
                driver="pi",
                runtime_profiles=["local"],
                env={"PI_MODEL": "m", "PI_AGENT_DIR_SEED": str(seed)},
            ),
            paths,
            run_id=run,
            session_id=None,
        )
        agent_dir = Path(prepared.env["PI_CODING_AGENT_DIR"])
        assert agent_dir.is_relative_to(home)
        agent_dir.mkdir(parents=True)
        # The executor writes the Run's rules before the process starts.
        (agent_dir / "AGENTS.md").write_text(f"rules for {run}")
        done = subprocess.run(
            prepared.command,
            env={**os.environ, **prepared.env, "PATH": f"{fake}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert done.returncode == 0, done.stderr
        assert (agent_dir / "settings.json").exists()
        outputs.append(done.stdout)
    assert outputs == ["rules for run-a", "rules for run-b"]
    assert (seed / "AGENTS.md").read_text() == "image default rules"
