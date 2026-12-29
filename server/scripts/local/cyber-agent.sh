#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
set -a
[[ -f .env.local ]] && source .env.local
[[ -f .env ]] && source .env
set +a

SERVICE_DATA_DIR="${DATA_DIR:-${ROOT}/datas}"
HOST="${CYBER_AGENT_HOST:-127.0.0.1}"
PORT="${CYBER_AGENT_PORT:-8000}"
CYBER_AGENT_URL="${CYBER_AGENT_URL:-http://${HOST}:${PORT}}"
DISPATCHER_URL="${CYBER_AGENT_DISPATCHER_URL:-}"
API_PID_FILE="${SERVICE_DATA_DIR}/api.pid"

usage() {
  cat <<'EOF'
Usage:
  ./scripts/local/cyber-agent.sh service start|stop|status|run

Environment:
  CYBER_AGENT_URL  CyberA API URL (default: http://127.0.0.1:8000)
  DATA_DIR         Service state directory
EOF
}

die_usage() {
  echo "$1" >&2
  usage >&2
  exit 2
}

api_url() {
  printf '%s%s' "${CYBER_AGENT_URL%/}" "$1"
}

api_ready() {
  curl -fsS "$(api_url /health)" >/dev/null 2>&1
}

dispatcher_ready() {
  [[ -n "$DISPATCHER_URL" ]] && \
    curl -fsS "${DISPATCHER_URL%/}/health" >/dev/null 2>&1
}

stop_pid() {
  local name="$1" pid_file="$2"
  [[ -f "$pid_file" ]] || return 0
  local pid
  pid="$(<"$pid_file")"
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid"
    echo "stopped ${name} pid=${pid}"
  fi
  rm -f "$pid_file"
}

service_start() {
  mkdir -p "$SERVICE_DATA_DIR"

  cd "$ROOT"
  if ! api_ready; then
    stop_pid "API" "$API_PID_FILE"
    rm -f "$API_PID_FILE"
    nohup uv run --locked --cache-dir "${UV_CACHE_DIR:-$ROOT/.uv-cache}" cyber-agent serve \
      --host "$HOST" \
      --port "$PORT" \
      >"${SERVICE_DATA_DIR}/api.log" 2>&1 &
    echo $! >"$API_PID_FILE"

    for _ in {1..30}; do
      if api_ready; then
        break
      fi
      sleep 1
    done
  fi

  if ! api_ready; then
    echo "CyberA API did not start; see ${SERVICE_DATA_DIR}/api.log" >&2
    stop_pid "API" "$API_PID_FILE" || true
    exit 1
  fi

  if [[ -n "$DISPATCHER_URL" ]] && ! dispatcher_ready; then
    echo "Standalone Dispatcher is unavailable: ${DISPATCHER_URL}" >&2
    echo "Start the standalone ../dispatcher service before creating projects." >&2
    exit 1
  fi

  echo "CyberA Server started: ${CYBER_AGENT_URL}"
  echo "API log: ${SERVICE_DATA_DIR}/api.log"
  [[ -n "$DISPATCHER_URL" ]] && echo "Dispatcher: ${DISPATCHER_URL}"
  return 0
}

service_run() {
  mkdir -p "$SERVICE_DATA_DIR"
  echo $$ >"$API_PID_FILE"
  exec uv run --locked cyber-agent serve \
    --host "$HOST" \
    --port "$PORT"
}

service_status() {
  local name="$1" pid_file="$2"
  if [[ -f "$pid_file" ]] && kill -0 "$(<"$pid_file")" 2>/dev/null; then
    echo "${name}: running pid=$(<"$pid_file")"
  else
    echo "${name}: stopped"
  fi
}

service_status_all() {
  service_status "API" "$API_PID_FILE"
  api_ready \
    && echo "API health: ready" \
    || echo "API health: unavailable"
  if [[ -n "$DISPATCHER_URL" ]]; then
    dispatcher_ready \
      && echo "Dispatcher health: ready (${DISPATCHER_URL})" \
      || echo "Dispatcher health: unavailable (${DISPATCHER_URL})"
  else
    echo "Dispatcher: not configured"
  fi
}

main() {
  case "${1:-}" in
    ""|-h|--help)
      usage
      ;;
    service)
      case "${2:-}" in
        start) [[ $# -eq 2 ]] || die_usage "service start takes no arguments"; service_start ;;
        run) [[ $# -eq 2 ]] || die_usage "service run takes no arguments"; service_run ;;
        stop) [[ $# -eq 2 ]] || die_usage "service stop takes no arguments"; stop_pid "API" "$API_PID_FILE" ;;
        status) [[ $# -eq 2 ]] || die_usage "service status takes no arguments"; service_status_all ;;
        *) die_usage "unknown service command: ${2:-<missing>}" ;;
      esac
      ;;
    *) die_usage "unknown command: $1" ;;
  esac
}

main "$@"
