#!/usr/bin/env bash
# 本地额度池验证入口；不读取部署配置、不连接远端服务。
set -euo pipefail
cd "$(dirname "$0")/../.."
case "${1:-tests}" in
  mysql)
    exec bash scripts/check/check-model-registry.sh mysql
    ;;
  pi-session)
    docker -H unix:///var/run/docker.sock info --format '{{.ServerVersion}}' >/dev/null
    docker -H unix:///var/run/docker.sock run --pull never --rm --network none --entrypoint python3 -e PYTHONPATH=/repo -e LLM_POOL_PI_FIXTURE=1 -e PI_OFFLINE=1 -e PI_TELEMETRY=0 -v "$PWD:/repo:ro" dast-worker:local -m unittest tests.unit.runtimes.test_pool_session -v
    ;;
  docker-executor)
    docker -H unix:///var/run/docker.sock info --format '{{.ServerVersion}}' >/dev/null
    LLM_POOL_LOCAL_DOCKER=1 .venv/bin/python -m pytest tests/integration/test_llm_pool_docker.py -q
    ;;
  launcher-linux)
    docker -H unix:///var/run/docker.sock run --pull never --rm --network none --entrypoint python -e PYTHONPATH=/repo/src:/repo -v "$PWD:/repo:ro" "${LLM_POOL_TEST_PYTHON_IMAGE:-agent-dispatcher:local}" -m unittest tests.unit.runtimes.test_pool_launcher -v
    ;;
  tests)
    shift || true
    if [[ $# -eq 0 ]]; then
      set -- tests/unit tests/integration/test_api.py ../packages/dispatcher-contracts/tests
    fi
    .venv/bin/python -m pytest "$@" -q
    ;;
  lint) shift; .venv/bin/ruff check "$@" ;;
  format) shift; .venv/bin/ruff format "$@" ;;
  shell-lint) bash -n scripts/check/check-llm-pool.sh scripts/llm-config.sh ;;
  *) echo 'usage: bash scripts/check/check-llm-pool.sh tests [paths]|mysql|launcher-linux|docker-executor|pi-session|lint|format|shell-lint' >&2; exit 2 ;;
esac
