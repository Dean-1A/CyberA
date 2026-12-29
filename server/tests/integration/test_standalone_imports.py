from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

SERVICE_ROOT = Path(__file__).resolve().parents[2]


def test_business_server_does_not_load_dispatcher_runtime() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SERVICE_ROOT)
    code = """
import cyber_agent.app
import sys
loaded = sorted(name for name in sys.modules if name.startswith('agent_dispatcher'))
assert not loaded, loaded
assert not any(name == 'secopilot' or name.startswith('secopilot.') for name in sys.modules)
"""
    subprocess.run(
        [sys.executable, "-c", code],
        cwd=SERVICE_ROOT,
        env=env,
        check=True,
    )


@pytest.mark.parametrize("module", [
    "cyber_agent.scenarios.investigation.binding",
    "cyber_agent.scenarios.investigation.scenario",
    "cyber_agent.scenarios.investigation.live_tools",
    "cyber_agent.scenarios.investigation.findings",
    "cyber_agent.scenarios.investigation.assets.seed",
    "cyber_agent.scenarios.investigation.dast.adapter",
])
def test_binding_modules_import_in_fresh_process_without_dispatcher(module):
    subprocess.run([sys.executable, "-c", "import importlib,sys; importlib.import_module(sys.argv[1]); assert not any(n.startswith('agent_dispatcher') for n in sys.modules)", module],
        cwd=SERVICE_ROOT, env={**os.environ, "PYTHONPATH": str(SERVICE_ROOT)}, check=True)
