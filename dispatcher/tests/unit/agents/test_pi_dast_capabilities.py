from types import SimpleNamespace

import pytest

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.runs.paths import RunPaths


@pytest.mark.parametrize(
    "scenario,phase,extra,enabled",
    [
        ("dast", "execute", {}, "1"),
        ("dast", "decide", {}, "0"),
        ("dast", "execute_conclude", {}, "0"),
        ("dast", "report", {}, "0"),
        ("other", "execute", {}, "0"),
        ("dast", "execute", {"AGENT_DISPATCHER_SETTLEMENT": "1"}, "0"),
        ("dast", "execute", {"AGENT_DISPATCHER_GRAPH_ONLY": "1"}, "0"),
    ],
)
def test_cli_capabilities_are_only_advertised_to_dast_execute(
    scenario, phase, extra, enabled
):
    spec = SimpleNamespace(
        correlation=SimpleNamespace(scenario=scenario, task_kind=phase, labels={}),
        result_tools=[SimpleNamespace(name="finish_intent")],
        live_tools=[],
    )
    # A profile's stale setting must not enable commands in a restricted phase.
    env = {"AGENT_DISPATCHER_DAST_CLI_CAPABILITIES": "1", **extra}
    result = PiDriver().run_env(spec, env)
    assert result["AGENT_DISPATCHER_DAST_CLI_CAPABILITIES"] == enabled
    if extra or phase == "report":
        assert "bash" not in result["AGENT_DISPATCHER_PI_TOOLS"].split(",")


def test_capability_extension_is_shipped_with_the_provider():
    files = PiDriver().runtime_files(RunPaths.for_attempt("capability-test", 1), run_id="capability-test")
    assert "/opt/agent-dispatcher/runtime-capabilities.ts" in files


def test_resumed_execute_reenables_default_tools_after_settlement():
    spec = SimpleNamespace(
        correlation=SimpleNamespace(scenario="other", task_kind="execute", labels={}),
        result_tools=[SimpleNamespace(name="finish_intent")],
        live_tools=[],
        resume_session_from="proj_1/g001/execute_conclude/i001",
    )
    result = PiDriver().run_env(spec, {"AGENT_DISPATCHER_SETTLEMENT": "0"})
    assert result["AGENT_DISPATCHER_PI_TOOLS"] == "+read,+bash,+edit,+write"
