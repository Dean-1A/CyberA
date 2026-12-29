#!/usr/bin/env bash
# Disposable local MySQL only. Never loads deployment env or reuses an existing DB.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"
DISPATCHER_ROOT="${AGENT_DISPATCHER_ROOT:-$REPO_ROOT/dispatcher}"
[[ -d "$DISPATCHER_ROOT/src/agent_dispatcher" ]] || { echo "matching Dispatcher checkout is required: $DISPATCHER_ROOT" >&2; exit 1; }
ENDPOINT="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}"
[[ "$ENDPOINT" == unix://* ]] || { echo 'MySQL gate requires a local Unix Docker endpoint' >&2; exit 1; }
DOCKER=(docker -H "$ENDPOINT")
"${DOCKER[@]}" info --format '{{.ServerVersion}}' >/dev/null
NAME="governance-mysql-$$-$RANDOM"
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
# Same server charset as deploy/local/compose.yaml.
"${DOCKER[@]}" run --pull never --platform linux/amd64 -d --name "$NAME" \
  --label cyber-agent-test=governance --tmpfs /var/lib/mysql \
  -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD=governance-test-only \
  -e MYSQL_ROOT_HOST=% -e MYSQL_DATABASE=governance_test mysql:5.7 \
  --character-set-server=utf8mb4 --collation-server=utf8mb4_bin >/dev/null
READY=0
for _ in $(seq 1 90); do
  if "${DOCKER[@]}" exec "$NAME" mysql --protocol=TCP -h127.0.0.1 -uroot -pgovernance-test-only -e 'SELECT 1' >/dev/null 2>&1; then
    READY=1; break
  fi
  sleep 1
done
[[ "$READY" == 1 ]] || { echo 'temporary MySQL did not become ready' >&2; exit 1; }
PORT="$("${DOCKER[@]}" port "$NAME" 3306/tcp | awk -F: '/^127.0.0.1:/ {print $NF}')"
[[ "$PORT" =~ ^[0-9]+$ ]] || exit 1
export CYBER_AGENT_SCHEMA_TEST_DATABASE_URL="mysql+pymysql://root:governance-test-only@127.0.0.1:$PORT/governance_test?charset=utf8mb4"
unset CYBER_AGENT_DATABASE_URL
export PYTHONPATH="$ROOT:$DISPATCHER_ROOT/src:$REPO_ROOT/packages/dispatcher-contracts/src${PYTHONPATH:+:$PYTHONPATH}"
uv run --no-sync python -m pytest -p tests.mysql_gate -p no:cacheprovider -q --maxfail=3 \
  tests "$REPO_ROOT/packages/dispatcher-contracts/tests" \
  "$@" &
TEST_PID=$!
status=0
wait "$TEST_PID" || status=$?
TEST_PID=""
exit "$status"
