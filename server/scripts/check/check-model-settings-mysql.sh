#!/usr/bin/env bash
# 只操作本次创建的本机 MySQL 容器与空库；不加载任何部署 env。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
if [[ "${1:-}" == "--all" ]]; then
  [[ $# -eq 1 ]] || { echo 'usage: check-model-settings-mysql.sh --all | [pytest paths/options]' >&2; exit 2; }
  .venv/bin/python -m pytest tests/unit ../packages/dispatcher-contracts/tests -q --durations=10 -rs
  logs="$(mktemp -d "${TMPDIR:-/tmp}/cyber-agent-check.XXXXXX")"
  echo "Integration logs: $logs"
  suites=(integration)
  pids=()
  stop_children() {
    for pid in "${pids[@]:-}"; do
      [[ -z "$pid" ]] || kill "$pid" 2>/dev/null || true
    done
    wait || true
  }
  trap stop_children EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  for suite in "${suites[@]}"; do
    echo "Starting $suite in its own disposable MySQL container"
    bash "$ROOT/scripts/check/check-model-settings-mysql.sh" "tests/$suite" > "$logs/$suite.log" 2>&1 &
    pids+=("$!")
  done
  status=0
  for index in "${!pids[@]}"; do
    if wait "${pids[$index]}"; then result=0; else result=$?; status=1; fi
    unset 'pids[index]'
    echo "=== ${suites[$index]} (exit $result) ==="
    tail -25 "$logs/${suites[$index]}.log"
  done
  exit "$status"
fi
DOCKER=(docker -H unix:///var/run/docker.sock)
"${DOCKER[@]}" info --format '{{.ServerVersion}}' >/dev/null
NAME="model-settings-test-$$-$RANDOM"
TEST_PID=""
cleanup() {
  if [[ -n "$TEST_PID" ]]; then
    kill "$TEST_PID" 2>/dev/null || true
    wait "$TEST_PID" 2>/dev/null || true
  fi
  "${DOCKER[@]}" rm -fv "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${DOCKER[@]}" run --pull never --platform linux/amd64 -d --name "$NAME" \
  --label cyber-agent-test=model-settings --tmpfs /var/lib/mysql \
  -p 127.0.0.1::3306 \
  -e MYSQL_ROOT_PASSWORD=dummy-model-settings-only -e MYSQL_ROOT_HOST=% \
  -e MYSQL_DATABASE=model_settings_test mysql:5.7 >/dev/null
READY=0
for _ in $(seq 1 90); do
  if "${DOCKER[@]}" exec "$NAME" mysql -uroot -pdummy-model-settings-only -e 'SELECT 1' >/dev/null 2>&1; then READY=1; break; fi
  sleep 1
done
[[ "$READY" == 1 ]] || { echo 'temporary MySQL did not become ready' >&2; exit 1; }
PORT="$("${DOCKER[@]}" port "$NAME" 3306/tcp | awk -F: '/^127.0.0.1:/ {print $NF}')"
[[ "$PORT" =~ ^[0-9]+$ ]] || exit 1
export CYBER_AGENT_SCHEMA_TEST_DATABASE_URL="mysql+pymysql://root:dummy-model-settings-only@127.0.0.1:$PORT/model_settings_test"
unset CYBER_AGENT_DATABASE_URL
export PYTHONPATH="$ROOT:$ROOT/../packages/dispatcher-contracts/src:$ROOT/../dispatcher/src${PYTHONPATH:+:$PYTHONPATH}"
if [[ $# -eq 0 ]]; then
  set -- tests/integration/test_model_settings.py tests/integration/test_scenario_admission.py tests/integration/test_model_registry_e2e.py tests/integration/test_stage_model_pools.py
fi
.venv/bin/python -m pytest "$@" -q --maxfail=3 --durations=10 -rs -o faulthandler_timeout=30 &
TEST_PID=$!
status=0
wait "$TEST_PID" || status=$?
TEST_PID=""
exit "$status"
