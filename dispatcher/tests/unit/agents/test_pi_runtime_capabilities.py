"""Image-build CLI probes feed a fixed manifest that Pi injects without adding tools."""

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
BUILD_PROBE = ROOT / "deploy/local_data/cli-capabilities.mjs"
MODULE = ROOT / "src/agent_dispatcher/agents/pi/runtime-capabilities.ts"
FIXTURE = ROOT / "tests/fixtures/pi-runtime-capabilities-probe.ts"


@pytest.fixture
def node():
    path = shutil.which("node")
    if not path:
        pytest.skip("Node 22+ is required for the production probe and extension")
    return path


@pytest.fixture
def bin_dir(tmp_path):
    path = tmp_path / "bin"
    path.mkdir()
    return path


def binary(directory, name, output, args, *, status=0, stderr=False):
    path = directory / name
    redirect = " >&2" if stderr else ""
    path.write_text(
        "#!/bin/sh\n"
        f"[ \"$*\" = {shlex.quote(args)} ] || exit 91\n"
        f"printf '%s\\n' {shlex.quote(output)}{redirect}\nexit {status}\n"
    )
    path.chmod(0o755)
    return path


def build_manifest(node, tmp_path, bin_dir):
    output = tmp_path / "capabilities.json"
    completed = subprocess.run(
        [node, str(BUILD_PROBE), str(output)],
        env={**os.environ, "PATH": str(bin_dir)},
        capture_output=True, text=True, timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(output.read_text())


def inject(node, tmp_path, manifest, *, skill=True):
    skill_path = tmp_path / "skills/dast-recon-scanner-cli/SKILL.md"
    if skill:
        skill_path.parent.mkdir(parents=True)
        skill_path.write_text("Local skill fixture")
    completed = subprocess.run(
        [node, "--experimental-strip-types", str(FIXTURE)],
        env={
            **os.environ,
            "CAPABILITIES_MODULE": MODULE.as_uri(),
            "AGENT_DISPATCHER_CLI_CAPABILITIES_FILE": str(manifest),
            "SKILL_PATH": str(skill_path),
        },
        capture_output=True, text=True, timeout=12,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def test_actual_path_subset_and_failed_versions_are_recorded(node, tmp_path, bin_dir):
    nucleus = binary(bin_dir, "nuclei", "Nuclei Engine Version: v3.7.1\nDO-NOT-INJECT", "-version", stderr=True)
    binary(bin_dir, "ffuf", "ffuf version: 2.1.0", "-V")
    binary(bin_dir, "nikto", "DO-NOT-INJECT: Missing dependency 9.9.9", "-Version", status=1)
    binary(bin_dir, "katana", "Current version: v1.5.0", "-version").chmod(0o644)

    data = build_manifest(node, tmp_path, bin_dir)
    assert data["available"] == [
        {"command": "nuclei", "path": str(nucleus), "version": "3.7.1"},
        {"command": "ffuf", "path": str(bin_dir / "ffuf"), "version": "2.1.0"},
    ]
    assert "DO-NOT-INJECT" not in json.dumps(data)
    unavailable = {entry["command"]: entry["reason"] for entry in data["unavailable"]}
    assert unavailable["nikto"] == "version_probe_failed"
    assert unavailable["katana"] == "not_installed"
    assert unavailable["pd-httpx"] == "not_installed"


def test_only_pd_httpx_is_probed(node, tmp_path, bin_dir):
    alias = binary(bin_dir, "pd-httpx", "projectdiscovery.io\nCurrent Version: v1.6.10", "-version")
    binary(bin_dir, "httpx", "Python httpx 0.28.1", "-version")
    data = build_manifest(node, tmp_path, bin_dir)
    assert data["available"] == [{"command": "pd-httpx", "path": str(alias), "version": "1.6.10"}]
    assert "httpx" not in {entry["command"] for entry in data["unavailable"]}


def test_manifest_is_injected_with_the_skill_entry(node, tmp_path, bin_dir):
    binary(bin_dir, "ffuf", "ffuf version: 2.1.0", "-V")
    manifest = tmp_path / "capabilities.json"
    data = build_manifest(node, tmp_path, bin_dir)
    injected = inject(node, tmp_path, manifest)
    assert injected["available"] == data["available"]
    assert injected["unavailable"] == data["unavailable"]
    assert injected["skill"]["name"] == "dast-recon-scanner-cli"


def test_missing_manifest_advertises_nothing(node, tmp_path):
    assert inject(node, tmp_path, tmp_path / "absent.json", skill=False) is None
