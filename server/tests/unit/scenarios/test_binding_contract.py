"""Reviewed phase schemas and shared instructions for each scenario."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cyber_agent.core.projects.models import CAPABILITIES
from cyber_agent.scenarios.investigation import binding as binding_module
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs.results import tool_specs as result_specs
from cyber_agent.scenarios.investigation.live_tools import tool_specs
from tests.binding_support import project_stub


def bindings():
    return [
        DastBinding(),
    ]


@pytest.mark.parametrize("binding", bindings(), ids=lambda b: b.project_type.value)
@pytest.mark.parametrize(
    "kind", ["decide", "execute", "execute_conclude", "instructions"]
)
def test_six_bindings_keep_reviewed_phase_and_instruction_contracts(binding, kind):
    expected = json.loads(
        (
            Path(__file__).resolve().parents[2]
            / "fixtures/investigation_tools_before_p36.json"
        ).read_text()
    )
    if kind == "instructions":
        encoded = binding.agent_instructions().encode()
    else:
        payload = {
            "live": tool_specs(kind, binding),
            "result": result_specs(
                kind,
                binding.result_models,
                browser="project_browser" in CAPABILITIES[binding.project_type],
            ),
        }
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
    assert (
        hashlib.sha256(encoded).hexdigest()
        == expected[f"{binding.project_type.value}/{kind}"]
    )


@pytest.mark.parametrize(
    "binding,prefix", [(DastBinding(), "DAST")]
)
@pytest.mark.parametrize(
    "override,age,expected",
    [
        (None, 31, False),
        ("1", 29, False),
        ("1", 30, True),
        ("60", 31, False),
        ("invalid", 31, False),
    ],
)
def test_shared_wall_timeout_keeps_environment_override_and_minimum(
    monkeypatch, binding, prefix, override, age, expected
):
    now = datetime(2026, 10, 29, tzinfo=UTC)
    monkeypatch.setattr(binding_module, "utc_now", lambda: now)
    monkeypatch.delenv(f"CYBER_AGENT_{prefix}_TIMEOUT_SECONDS", raising=False)
    if override is not None:
        monkeypatch.setenv(f"CYBER_AGENT_{prefix}_TIMEOUT_SECONDS", override)
    assert (
        binding.timed_out(project_stub(created_at=now - timedelta(seconds=age)), 180)
        is expected
    )

