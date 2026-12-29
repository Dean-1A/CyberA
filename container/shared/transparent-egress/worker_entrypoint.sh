#!/bin/sh
set -eu
# System trust first: tools get the gateway CA via the injected CA variables.
python3 /opt/cyber-agent-egress/trust.py system
# Chromium reads $HOME/.pki/nssdb. The project browser service starts from this
# entrypoint, before any Pi Run, so its trust is installed here as well.
# Inherited defaults can be a dangling symlink (e.g. /home/kali without its
# target), so probe by creating the NSS directory and fall back to /root.
if ! mkdir -p "${HOME:-}/.pki/nssdb" 2>/dev/null; then
    HOME=/root
    export HOME
    mkdir -p "$HOME"
fi
python3 /opt/cyber-agent-egress/trust.py browser
exec "$@"
