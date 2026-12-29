#!/usr/bin/env bash
# Offline merge gate: lint, every suite that needs no MySQL/Docker/Worker/live
# service, and the frontend typecheck + unit tests. A red gate means not mergeable.
# MySQL, Worker/browser, packaging and live acceptance keep their own check-*.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
PYTHON="${TEST_PYTHON:-$ROOT/.venv/bin/python}"
uv run --no-sync --python "$PYTHON" python -m ruff check .
uv run --no-sync --python "$PYTHON" python -m pytest -q -p no:cacheprovider \
  tests "$REPO_ROOT/packages/dispatcher-contracts/tests" --ignore=tests/integration "$@"
if [ ! -d "$REPO_ROOT/web/node_modules" ]; then
  echo "web/node_modules missing: run scripts/local/frontend.sh ci first" >&2
  exit 1
fi
bash scripts/local/frontend.sh check
