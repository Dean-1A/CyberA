#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
files=(src/agent_dispatcher/runs/service.py src/agent_dispatcher/api/routes/runs.py tests/unit/runs/test_batch_reads.py tests/integration/test_event_pagination.py)
if [[ "${1:-}" == format ]]; then
  .venv/bin/ruff check --fix "${files[@]}"
  .venv/bin/ruff format "${files[@]}"
else
  .venv/bin/ruff check "${files[@]}"
  .venv/bin/pytest tests/unit/runs tests/integration -q
fi
