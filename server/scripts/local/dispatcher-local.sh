#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
DISPATCHER_ROOT="${DISPATCHER_ROOT:-${REPO_ROOT}/dispatcher}"
ENV_FILE="${DISPATCHER_ENV_FILE:-${DISPATCHER_ROOT}/.env.local}"
DISPATCHER_BIN="${DISPATCHER_BIN:-${DISPATCHER_ROOT}/.venv/bin/agent-dispatcher}"
DISPATCHER_CONFIG="${DISPATCHER_CONFIG:-${REPO_ROOT}/deploy/local/dispatcher.yaml}"
HOST="${DISPATCHER_HOST:-127.0.0.1}"
PORT="${DISPATCHER_PORT:-8090}"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "missing dispatcher env: ${ENV_FILE}" >&2
  exit 1
fi
if [[ ! -x "$DISPATCHER_BIN" ]]; then
  echo "missing dispatcher binary: ${DISPATCHER_BIN}" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

exec "$DISPATCHER_BIN" --config "$DISPATCHER_CONFIG" --host "$HOST" --port "$PORT"
