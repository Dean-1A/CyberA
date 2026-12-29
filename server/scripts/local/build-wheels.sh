#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
"$ROOT/scripts/local/frontend.sh" ci
"$ROOT/scripts/local/frontend.sh" build
uv build --wheel
uv build --wheel --out-dir "$ROOT/dist" "$REPO_ROOT/packages/dispatcher-contracts"
uv export --frozen --no-dev --no-emit-project --no-emit-package agent-dispatcher-contracts --format requirements-txt > dist/runtime-requirements.txt
printf '%s\n' 'Wheels and pinned runtime requirements are ready in dist/.'
