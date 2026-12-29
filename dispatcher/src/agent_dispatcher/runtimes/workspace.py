from __future__ import annotations

import shlex

from dispatcher_contracts import ArchiveWorkspaceSpec

WORKSPACE_MARKER = "/tmp/agent-dispatcher/workspace.identity"
WORKSPACE_INIT = (
    "mkdir -p /tmp/agent-dispatcher/runs /opt/agent-dispatcher /home/user"
)


def workspace_fetch_command(workspace: ArchiveWorkspaceSpec) -> str:
    if workspace.source_url is None:
        raise RuntimeError("workspace source_url is required for new identity")
    # Explicit bash: remote shells may be /bin/sh without pipefail. Stream the
    # gzip tarball (.tgz) without retaining an archive copy on the worker.
    script = (
        "set -euo pipefail\n"
        f"curl -fsSL {shlex.quote(str(workspace.source_url))} "
        "| tar -xzf - -C /home/user\n"
        f"printf %s {shlex.quote(workspace.identity)} > {WORKSPACE_MARKER}\n"
    )
    return "bash -c " + shlex.quote(script)
