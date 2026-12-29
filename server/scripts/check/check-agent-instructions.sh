#!/usr/bin/env bash
# 可通过 TEST_PYTHON 复用主工作区虚拟环境；不修改其依赖或 editable 安装。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT:$REPO_ROOT/packages/dispatcher-contracts/src${PYTHONPATH:+:$PYTHONPATH}"
PYTHON="${TEST_PYTHON:-$ROOT/.venv/bin/python}"
files=(
  "$REPO_ROOT/packages/dispatcher-contracts/src/dispatcher_contracts/models.py"
  "$REPO_ROOT/packages/dispatcher-contracts/tests/test_agent_instructions.py"
  cyber_agent/scenarios/investigation/scenario.py
  tests/unit/scenarios/test_scenario_agent_rules.py
)
case "${1:-}" in
  --format) "$PYTHON" -m ruff check --fix "${files[@]}"; exec "$PYTHON" -m ruff format "${files[@]}" ;;
  --lint) "$PYTHON" -m ruff check "${files[@]}"; exec "$PYTHON" -m ruff format --check "${files[@]}" ;;
esac
exec "$PYTHON" -m pytest \
  "$REPO_ROOT/packages/dispatcher-contracts/tests" \
  tests/unit/scenarios/test_scenario_agent_rules.py \
  tests/unit/scenarios/test_investigation.py tests/unit/test_core_contracts.py \
  "$@"
