#!/usr/bin/env bash
# Disposable local MySQL only. Never loads deployment env or reuses an existing DB.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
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
"${DOCKER[@]}" run --pull never --platform linux/amd64 -d --name "$NAME" \
  --label agent-dispatcher-test=governance --tmpfs /var/lib/mysql \
  -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD=governance-test-only \
  -e MYSQL_ROOT_HOST=% -e MYSQL_DATABASE=governance_test mysql:5.7 >/dev/null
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
export LLM_POOL_TEST_MYSQL="mysql+pymysql://root:governance-test-only@127.0.0.1:$PORT/registry_test_entry?charset=utf8mb4"
unset DISPATCHER_DATABASE_URL
export PYTHONPATH="$ROOT:$ROOT/src:$ROOT/../packages/dispatcher-contracts/src${PYTHONPATH:+:$PYTHONPATH}"
uv run --no-sync python -m pytest -p tests.mysql_gate -p no:cacheprovider -q --maxfail=3 \
  tests/integration/test_llm_pool_mysql.py \
  tests/unit/runs/test_llm_pool.py tests/unit/runs/test_binding_faults.py \
  tests/unit/runs/test_service.py tests/unit/runs/test_project_browser.py \
  tests/unit/runs/test_project_browser_api.py \
  tests/unit/runs/test_controls.py tests/unit/runs/test_destroyed_quota_recovery.py \
  tests/unit/runs/test_cancel_missing.py tests/unit/runs/test_namespace.py \
  tests/unit/llm/test_registry_api.py tests/unit/llm/test_registry_redaction.py \
  tests/unit/llm/test_streaming.py tests/unit/runs/test_daemon.py \
  tests/unit/runs/test_quota_resume.py tests/unit/llm/test_model_deletion.py \
  tests/unit/llm/test_binding_resume.py tests/unit/llm/test_binding_deletion.py tests/unit/approvals "$@" &
TEST_PID=$!
status=0
wait "$TEST_PID" || status=$?
TEST_PID=""
exit "$status"
