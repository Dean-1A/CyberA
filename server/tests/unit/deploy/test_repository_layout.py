"""Deployment/container source layout contracts; no Docker or remote access."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]


@pytest.mark.parametrize(
    "path",
    [
        "server/scripts/local/build-wheels.sh",
    ],
)
def test_layout_retains_required_resources(path):
    assert (ROOT / path).is_file(), path


@pytest.mark.parametrize(
    "path",
    [
        "deploy/server/Dockerfile.local-frontend",
        "deploy/jms/verification_worker.py",
        "deploy/jms/source.py",
        "container/src-validation/skills",
        # CyberGym was retired; DAST remains.
        "container/cybergym",
        "deploy/images/cybergym-worker.Dockerfile",
        "scripts/local/cybergym_tasks.py",
        "scripts/local/seed-demo.py",
        "container/src-validation/check-auth-skills.py",
        # The project only runs on the local shared stack.
        "deploy/release",
        "deploy/targets",
        "scripts/check/inspect_db_config.py",
        # Traffic capture is the explicit proxy only; iptables redirection is gone.
        "deploy/images/egress-gateway/transparent",
    ],
)
def test_retired_build_and_polling_entrypoints_are_removed(path):
    assert not (ROOT / path).exists(), path


@pytest.mark.parametrize(
    "scenario,image,platform",
    [
        ("dast", "dast-worker:local", []),
    ],
)
def test_relocated_worker_build_script_uses_repo_context(
    tmp_path, scenario, image, platform
):
    # Run from outside the repo and intercept every Docker invocation locally.
    docker = tmp_path / "docker"
    docker.write_text(
        '#!/bin/bash\nprintf "%s\\n" "$PWD" "$@" "---" >> "$DOCKER_LOG"\n'
    )
    docker.chmod(0o755)
    log = tmp_path / "docker.log"
    result = subprocess.run(
        [
            "bash", str(ROOT / "container" / scenario / "build.sh"),
            "--no-cache", "--build-arg", "REGRESSION=value with spaces",
        ],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": str(tmp_path) + os.pathsep + os.defpath,
            "DOCKER_LOG": str(log),
        },
        capture_output=True,
        text=True,
        check=True,
    )
    commands = log.read_text().split("---\n")
    assert commands[0].splitlines() == [
        str(ROOT), "build", *platform,
        "-f", "container/base/Dockerfile", "-t", "worker-base:local", ".",
    ]
    assert commands[1].splitlines() == [
        str(ROOT), "build", *platform,
        "--build-arg", "WORKER_BASE_IMAGE=worker-base:local",
        "-f", f"container/{scenario}/Dockerfile", "-t", image,
        "--no-cache", "--build-arg", "REGRESSION=value with spaces", ".",
    ]
    assert commands[2].splitlines() == [
        str(ROOT), "image", "inspect", image, "--format",
        "built {{.RepoTags}} {{.Size}}",
    ]
    assert commands[3] == ""
    assert result.returncode == 0

