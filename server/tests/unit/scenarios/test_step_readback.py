from types import SimpleNamespace

import pytest

from cyber_agent.scenarios.investigation import worker_readback as wb
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs.tools import specs


def test_decide_targets_step_and_binds_page_to_owner():
    for binding in (DastBinding(),):
        schema = next(
            x["input_schema"]
            for x in specs("decide", binding)
            if x["name"] == "get_worker_output"
        )
        assert schema["required"] == ["step_id"]
        assert "run_id" not in schema["properties"]
    client = SimpleNamespace(
        event_window=lambda ids, **args: {
            "events": [],
            "snapshot": 123,
            "older": 80,
            "newer": None,
        }
    )

    def page(project, args):
        return wb.read(
            client,
            "test-key",
            "test",
            ({"step_id": "i005"}, ["run"], (project, "g001", "i005")),
            args,
        )

    cursor = page("p1", {})["older_cursor"]
    assert page("p1", {"cursor": cursor})["step_id"] == "i005"
    with pytest.raises(wb.repo.SolvingConflict):
        page("p2", {"cursor": cursor})
