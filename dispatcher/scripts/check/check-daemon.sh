#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
.venv/bin/ruff check src/agent_dispatcher/runs/daemon.py src/agent_dispatcher/api/app.py tests/unit/runs/test_daemon.py tests/unit/agents/test_pi_result_stop.py
.venv/bin/pytest tests/unit/runs/test_daemon.py tests/unit/runs/test_executor.py tests/unit/agents tests/unit/sandbox_tools/test_result_tool.py tests/integration/test_api.py -q
