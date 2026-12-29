#!/usr/bin/env bash
# 仅本 worktree 的离线单元验证；不读取部署配置或业务数据库。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
unset PYTHONPATH PYTHONHOME
export PYTHONPATH="$ROOT:$REPO_ROOT/packages/dispatcher-contracts/src"
case "${1:-unit}" in
  prepare)
    if [[ ! -x .venv/bin/python ]]; then uv venv --python 3.12 .venv; fi
    uv pip install --python .venv/bin/python 'pydantic>=2,<3' 'SQLAlchemy>=2,<3' 'PyMySQL>=1.1,<2' pytest ruff
    ;;
  prepare-full) uv sync --locked --no-install-project --group dev ;;
  unit)
    .venv/bin/python -m pytest "$REPO_ROOT/packages/dispatcher-contracts/tests" tests/unit/persistence tests/unit/model/test_model_settings.py -q
    ;;
  tests) shift; .venv/bin/python -m pytest "$@" -q ;;
  mysql) shift; exec bash scripts/check/check-model-settings-mysql.sh "$@" ;;
  render) .venv/bin/python scripts/check/render_mysql_schema.py ;;
  lint) shift; .venv/bin/ruff check "$@" ;;
  format) shift; .venv/bin/ruff format "$@" ;;
  *) echo 'usage: check-model-settings.sh prepare|unit|render|lint|format' >&2; exit 2 ;;
esac
