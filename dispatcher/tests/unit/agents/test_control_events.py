import json

from agent_dispatcher.agents.pi.driver import PI_PROVIDER_PATH, PiDriver
from agent_dispatcher.runs.paths import RunPaths


def test_control_and_budget_runtime_files_are_packaged():
    files = PiDriver().runtime_files(RunPaths.for_attempt("run-1", 1), run_id="run-1")
    assert PI_PROVIDER_PATH in files
    assert "/opt/agent-dispatcher/control.ts" in files
    assert "/opt/agent-dispatcher/budget.ts" in files
    assert "/opt/agent-dispatcher/live-tools.ts" in files
    assert "installControl" in files["/opt/agent-dispatcher/control.ts"]
    assert "planner_checkpoint" in files["/opt/agent-dispatcher/control.ts"]


def test_control_events_become_phase_records():
    driver = PiDriver()
    events = driver.parse_event(
        {"type": "dispatcher_control", "kind": "steer", "state": "applied"},
        driver.new_event_state(),
    )
    assert events[0].kind == "phase"
    assert '"agent_control"' in events[0].content
    assert "steer" in events[0].content


def test_control_events_preserve_actual_prompt_and_command():
    driver = PiDriver()
    event = {
        "type": "dispatcher_control",
        "kind": "steer",
        "state": "applied",
        "control_id": "control-1",
        "message": "改查另一端点\n保留证据",
        "prompt": "规划器实时指引（请结合当前进展调整策略或及时止损）：改查另一端点\n保留证据",
    }
    events = driver.parse_event(event, driver.new_event_state())
    body = json.loads(events[0].content)
    assert body == {"phase": "agent_control", **{k: v for k, v in event.items() if k != "type"}}
    assert events[0].agent_id == "pi:root"


def test_control_events_do_not_invent_missing_prompt():
    driver = PiDriver()
    events = driver.parse_event(
        {"type": "dispatcher_control", "kind": "stop", "state": "applied", "message": "已验证"},
        driver.new_event_state(),
    )
    body = json.loads(events[0].content)
    assert body["message"] == "已验证"
    assert "prompt" not in body
