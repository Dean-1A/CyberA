#!/usr/bin/env bash
# 可通过 TEST_PYTHON 复用主工作区虚拟环境；源码及协议始终从当前 worktree 加载。
# 设置 PI_SDK_ENTRY=<已安装 Pi 的 dist/index.js> 可额外验证原生规则加载。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT/src:$REPO_ROOT/packages/dispatcher-contracts/src:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
PYTHON="${TEST_PYTHON:-$ROOT/.venv/bin/python}"
files=(
  "$REPO_ROOT/packages/dispatcher-contracts/src/dispatcher_contracts/models.py"
  "$REPO_ROOT/packages/dispatcher-contracts/tests/test_agent_instructions.py"
  src/agent_dispatcher/agents/pi/driver.py
  src/agent_dispatcher/runs/executor.py src/agent_dispatcher/runs/service.py
  tests/unit/runs/test_executor.py
)
case "${1:-}" in
  --format) "$PYTHON" -m ruff check --fix "${files[@]}"; exec "$PYTHON" -m ruff format "${files[@]}" ;;
  --lint) "$PYTHON" -m ruff check "${files[@]}"; exec "$PYTHON" -m ruff format --check "${files[@]}" ;;
esac
exec "$PYTHON" -m pytest \
  "$REPO_ROOT/packages/dispatcher-contracts/tests" \
  tests/unit/runs/test_executor.py tests/unit/agents tests/unit/test_config.py \
  "$@"
