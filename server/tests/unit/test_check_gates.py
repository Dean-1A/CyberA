"""Regression checks for acceptance gates themselves."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.contract_sync import assert_contract_copies, peer_repository


@pytest.mark.parametrize("body,expected", [
    ("def test_case(): pass", 0),
    ("import pytest\ndef test_case(): pytest.skip('missing prerequisite')", 1),
    ("import pytest\n@pytest.mark.xfail(reason='known issue')\ndef test_case(): assert False", 1),
    ("import pytest\npytest.skip('missing dependency', allow_module_level=True)", 1),
])
def test_mysql_gate_rejects_skipped_or_xfailed_cases(tmp_path, body, expected):
    (tmp_path / "test_probe.py").write_text(body + "\n")
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "tests.mysql_gate", "-p", "no:cacheprovider", "-q", str(tmp_path)],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(root)},
        capture_output=True, text=True,
    )
    assert result.returncode == expected, result.stdout + result.stderr


@pytest.mark.parametrize(
    "change", ["registry", "missing", "extra", "test_drift", "fixture_drift", "standalone"]
)
@pytest.mark.parametrize("local,other", [
    ("cyber-agent", "agent-dispatcher"), ("agent-dispatcher", "cyber-agent"),
])
def test_contract_gate_checks_complete_matching_peer(
    tmp_path, monkeypatch, change, local, other
):
    monkeypatch.delenv("AGENT_DISPATCHER_ROOT", raising=False)
    root, peer = tmp_path / local, tmp_path / other
    package = "packages/dispatcher-contracts"
    relative = f"{package}/src/dispatcher_contracts"
    for checkout in (root, peer):
        directory = checkout / relative
        directory.mkdir(parents=True)
        for name in ("__init__", "capacity", "hashing", "model_faults", "models", "registry"):
            (directory / f"{name}.py").write_text("# identical\n")
        (checkout / package / "tests" / "fixtures").mkdir(parents=True)
        (checkout / package / "tests" / "test_models.py").write_text("# identical\n")
        (checkout / package / "tests" / "fixtures" / "hash.sha256").write_text("0\n")
    assert_contract_copies(root)
    if change == "standalone":
        peer.rename(tmp_path / "unrelated")
        assert_contract_copies(root)
        return
    if change == "registry":
        (peer / relative / "registry.py").write_text("# drift\n")
    elif change == "missing":
        (peer / relative / "registry.py").unlink()
    elif change == "test_drift":
        (peer / package / "tests" / "test_models.py").write_text("# drift\n")
    elif change == "fixture_drift":
        (peer / package / "tests" / "fixtures" / "hash.sha256").write_text("1\n")
    else:
        (peer / relative / "new_contract.py").touch()
    with pytest.raises(AssertionError):
        assert_contract_copies(root)


def test_peer_repository_is_the_monorepo_sibling(monkeypatch):
    monkeypatch.delenv("AGENT_DISPATCHER_ROOT", raising=False)
    assert peer_repository(Path("dast-only/cyber-agent")) == Path("dast-only/agent-dispatcher")
    assert peer_repository(Path("dast-only/agent-dispatcher")) == Path("dast-only/cyber-agent")
    with pytest.raises(AssertionError):
        peer_repository(Path("dast-only/other"))
    monkeypatch.setenv("AGENT_DISPATCHER_ROOT", "/elsewhere/agent-dispatcher")
    assert peer_repository(Path("dast-only/cyber-agent")) == Path("/elsewhere/agent-dispatcher")
