#!/usr/bin/env bash
# 独立 worktree、虚拟凭据、临时 SQLite；不加载 YAML/env 或连接外部服务。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
unset PYTHONPATH PYTHONHOME
export PYTHONPATH="$ROOT/src:$REPO_ROOT/packages/dispatcher-contracts/src:$ROOT"
case "${1:-unit}" in
  prepare)
    if [[ ! -x .venv/bin/python ]]; then uv venv --python 3.12 .venv; fi
    uv pip install --python .venv/bin/python 'pydantic>=2,<3' 'SQLAlchemy>=2,<3' pytest ruff PyYAML jsonschema httpx fastapi 'cryptography>=44,<47' PyMySQL uvicorn docker
    ;;
  unit) .venv/bin/python -m pytest "$REPO_ROOT/packages/dispatcher-contracts/tests" tests/unit/persistence tests/unit/llm tests/unit/runs/test_llm_pool.py -q ;;
  tests) shift; .venv/bin/python -m pytest "$@" -q ;;
  lock) uv lock ;;
  prepare-full) uv sync --locked ;;
  doctor) command -v docker; docker -H unix:///var/run/docker.sock info --format '{{.ServerVersion}}' ;;
  mysql) exec bash scripts/check/check-mysql.sh ;;
  pending) .venv/bin/python -m pytest tests/unit/llm/test_registry_pending.py -q ;;
  render) .venv/bin/python scripts/check/render_mysql_schema.py ;;
  lint) shift; .venv/bin/ruff check "$@" ;;
  format) shift; .venv/bin/ruff format "$@" ;;
  *) echo 'usage: check-model-registry.sh prepare|prepare-full|lock|unit|tests|pending|render|lint|format|doctor|mysql' >&2; exit 2 ;;
esac
