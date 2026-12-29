#!/usr/bin/env bash
# 两仓 MySQL DDL 静态校验；不连接或修改运行数据库。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DISPATCHER_ROOT="${AGENT_DISPATCHER_ROOT:-$ROOT/../dispatcher}"
cd "$ROOT"
case "${1:-check}" in
  prepare)
    (cd "$DISPATCHER_ROOT" && uv lock)
    uv lock
    .venv/bin/python scripts/check/render_mysql_schema.py
    ;;
  check) ;;
  *) echo "Usage: $0 prepare|check"; exit 2 ;;
esac
.venv/bin/ruff check cyber_agent/persistence/schema_comments.py cyber_agent/persistence/tables tests/unit/persistence
.venv/bin/pytest tests/unit/persistence -q
(cd "$DISPATCHER_ROOT" && .venv/bin/ruff check src/agent_dispatcher/persistence tests/unit/persistence && .venv/bin/pytest tests/unit/persistence -q)
