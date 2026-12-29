#!/usr/bin/env bash
# Offline merge gate: lint, every suite that needs no MySQL/Docker/live service,
# and the Worker browser service tests that run outside the image. A red gate means
# not mergeable. MySQL, Docker smoke and in-image browser tests keep their own scripts.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
PYTHON="${TEST_PYTHON:-$ROOT/.venv/bin/python}"
uv run --no-sync --python "$PYTHON" python -m ruff check .
uv run --no-sync --python "$PYTHON" python -m pytest -q -p no:cacheprovider \
  tests/unit "$REPO_ROOT/packages/dispatcher-contracts/tests" "$@"
cd deploy/local_data/browser
node --test shared-extension.test.mjs session-extension.test.mjs browser-service.test.mjs browser-service-transport.test.mjs browser-service-backend.test.mjs identity-sessions.test.mjs trusted-state.test.mjs
