#!/usr/bin/env bash
# 仅本机验证：不加载部署 env、不拉镜像、不调用真实 Dispatcher/LLM。
set -euo pipefail
cd "$(dirname "$0")/../.."
for name in $(compgen -v | grep -E '^(CYBER_AGENT_|BENCHMARK_)' || true); do
  unset "$name"
done
case "${1:-tests}" in
  tests)
    shift || true
    if [[ $# -eq 0 ]]; then
      set -- tests/unit/model/test_llm_capacity.py ../packages/dispatcher-contracts/tests
    fi
    .venv/bin/pytest "$@" -q
    ;;
  mysql)
    shift
    name="cyber-capacity-test-$$"
    cleanup() { docker -H unix:///var/run/docker.sock rm -fv "$name" >/dev/null 2>&1 || true; }
    trap cleanup EXIT
    docker -H unix:///var/run/docker.sock run --pull never -d --name "$name" \
      -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD=local-capacity-test \
      -e MYSQL_ROOT_HOST=% -e MYSQL_DATABASE=cyber_capacity_test \
      --tmpfs /var/lib/mysql mysql:5.7 >/dev/null
    for attempt in $(seq 1 90); do
      if docker -H unix:///var/run/docker.sock exec "$name" mysql -h127.0.0.1 \
        -uroot -plocal-capacity-test -e 'SELECT 1' >/dev/null 2>&1; then break; fi
      sleep 1
    done
    port="$(docker -H unix:///var/run/docker.sock port "$name" 3306 | sed 's/.*://')"
    export CYBER_AGENT_SCHEMA_TEST_DATABASE_URL="mysql+pymysql://root:local-capacity-test@127.0.0.1:${port}/cyber_capacity_test?charset=utf8mb4"
    if [[ $# -eq 0 ]]; then
      set -- tests/unit tests/integration ../packages/dispatcher-contracts/tests
    fi
    .venv/bin/pytest "$@" -q
    ;;
  lint)
    .venv/bin/ruff check cyber_agent/core/runs/client.py cyber_agent/core/runs/capacity.py \
      cyber_agent/core/runs/coordinator.py ../packages/dispatcher-contracts/src/dispatcher_contracts \
      tests/unit/model/test_llm_capacity.py tests/integration/test_llm_capacity_coordinator.py tests/llm_capacity_support.py
    bash -n scripts/check/check-llm-capacity.sh
    git diff --check
    ;;
  format)
    .venv/bin/ruff format cyber_agent/core/runs/client.py cyber_agent/core/runs/capacity.py \
      cyber_agent/core/runs/coordinator.py tests/unit/model/test_llm_capacity.py \
      tests/integration/test_llm_capacity_coordinator.py tests/llm_capacity_support.py
    ;;
  *) echo 'usage: check-llm-capacity.sh tests [paths]|mysql [paths]|lint|format' >&2; exit 2 ;;
esac
