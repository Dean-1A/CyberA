"""Prompt transport must not put unbounded text in a single exec argument."""

import hashlib
import subprocess
import sys
from dataclasses import replace
from types import SimpleNamespace

from agent_dispatcher.agents.base import shell_with_prompt
from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.runs.paths import RunPaths


def test_pi_driver_reads_prompt_from_stdin(tmp_path):
    path = tmp_path / "prompt ' quoted.md"
    profile = SimpleNamespace(env={"PI_MODEL": "test-model"})
    paths = replace(RunPaths.for_attempt("test", 1), prompt=str(path))
    prepared = PiDriver().prepare_execute(
        profile, paths, run_id="test", session_id="previous-session"
    )
    command = prepared.command[-1]
    assert "$(cat" not in command
    assert " < " in command
    assert "--session previous-session" in command
    assert "--mode json" in command


def test_large_prompt_is_not_an_argument_and_cannot_execute_shell(tmp_path):
    path = tmp_path / "prompt ' quoted.md"
    marker = tmp_path / "must-not-exist"
    content = (f"中文 ' \" $(touch {marker}) `false`\n" * 10000).encode()
    path.write_bytes(content)
    command = shell_with_prompt(
        [
            sys.executable,
            "-c",
            "import sys,hashlib; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())",
        ],
        str(path),
        stdin=True,
    )
    assert sum(len(arg.encode()) for arg in command) < 4096
    result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == hashlib.sha256(content).hexdigest()
    assert not marker.exists()


def test_missing_prompt_fails_before_worker_starts(tmp_path):
    marker = tmp_path / "started"
    command = shell_with_prompt(
        [
            sys.executable,
            "-c",
            f"from pathlib import Path; Path({str(marker)!r}).touch()",
        ],
        str(tmp_path / "absent.md"),
        stdin=True,
    )
    result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert not marker.exists()
