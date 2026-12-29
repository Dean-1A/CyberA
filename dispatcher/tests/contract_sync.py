"""Verify the shared contracts package (or matching sibling copies)."""

import os
from pathlib import Path

PEERS = {
    "server": "dispatcher",
    "dispatcher": "server",
    "agent-dispatcher": "cyber-agent",
    "cyber-agent": "agent-dispatcher",
}
PACKAGE = Path("packages/dispatcher-contracts")
# Sources, their tests and test fixtures are kept byte-identical when duplicated.
COPIED = ("src/dispatcher_contracts/*.py", "tests/*.py", "tests/fixtures/*")


def peer_repository(root):
    """Pair ``<monorepo>/server`` with ``<monorepo>/dispatcher`` (and legacy names)."""
    root = Path(root)
    peer = PEERS.get(root.name)
    if peer is None:
        raise AssertionError(f"Cannot identify the peer repository for {root}")
    override = (
        os.environ.get("AGENT_DISPATCHER_ROOT")
        if peer in ("dispatcher", "agent-dispatcher")
        else None
    )
    return Path(override) if override else root.parent / peer


def _package_root(root):
    local = Path(root) / PACKAGE
    if local.is_dir():
        return local
    shared = Path(root).parent / PACKAGE
    if shared.is_dir():
        return shared
    return local


def contract_files(root):
    base = _package_root(root)
    return {
        path.relative_to(base): path
        for pattern in COPIED
        for path in base.glob(pattern)
        if path.is_file()
    }


def assert_contract_copies(root):
    root = Path(root)
    other = peer_repository(root)
    sources = contract_files(root)
    assert sum(path.parts[0] == "src" for path in sources) >= 6, "Contract sources are missing"
    if not other.is_dir():
        return  # Standalone source distributions do not require the peer repository.
    if _package_root(root).resolve() == _package_root(other).resolve():
        # Single shared package at monorepo root; ensure no stale per-service copy remains.
        assert not (root / PACKAGE).exists(), f"Stale duplicate contracts copy in {root}"
        assert not (other / PACKAGE).exists(), f"Stale duplicate contracts copy in {other}"
        return
    peers = contract_files(other)
    assert sources.keys() == peers.keys(), "Contract file sets differ"
    for name, source in sources.items():
        assert source.read_bytes() == peers[name].read_bytes(), str(name)
