import json

import pytest

from agent_dispatcher.agents.pi.driver import PiDriver
from tests.fixtures.executor import parse_events


@pytest.mark.parametrize(
    "event_type,state", [("compaction_start", "started"), ("compaction_end", "ended")]
)
def test_compaction_events_reach_frontend_phase_timeline(event_type, state):
    events = parse_events(
        PiDriver(),
        json.dumps({"type": event_type, "tokensBefore": 1000}) + "\n", ""
    )
    assert len(events) == 1
    assert events[0].kind == "phase"
    payload = json.loads(events[0].content)
    assert payload["phase"] == "compaction"
    assert payload["state"] == state
    assert payload["tokensBefore"] == 1000
