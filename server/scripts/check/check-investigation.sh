#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export UV_CACHE_DIR="${UV_CACHE_DIR:-/tmp/cyber-agent-uv-cache}"
if [[ $# -eq 0 ]]; then
  set -- pytest tests/unit tests/integration -q
fi
uv run --locked --group dev "$@"
