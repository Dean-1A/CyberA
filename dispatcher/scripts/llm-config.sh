#!/usr/bin/env bash
# preview/apply 从 stdin 接收敏感 JSON，不回显；所有写操作经单进程管理 API。
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo 'usage: bash scripts/llm-config.sh config|preview|apply|status|leases CONFIG.yaml [SERVER_ORIGIN]' >&2
  exit 2
fi
case "$1" in
  config|preview|apply|status|leases)
    export PYTHONPATH="$PWD/src:$PWD/../packages/dispatcher-contracts/src"
    exec .venv/bin/python -m agent_dispatcher.cli --config "$2" --llm-config "$1" --server "${3:-http://127.0.0.1:8090}"
    ;;
  *) echo 'explicit API action required' >&2; exit 2 ;;
esac
