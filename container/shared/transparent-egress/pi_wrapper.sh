#!/bin/sh
set -eu
# Docker exec need not wait for ENTRYPOINT to finish installing trust; the same
# locked, idempotent steps run again before Pi.
exec /opt/cyber-agent-egress/worker_entrypoint.sh /usr/local/bin/pi.real "$@"
