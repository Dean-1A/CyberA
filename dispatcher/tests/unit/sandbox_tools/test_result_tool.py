from __future__ import annotations

import json

import pytest

from agent_dispatcher.sandbox_tools.result.server import (
    LocalResultStore,
    ResultToolError,
    load_tools,
)


def test_schema_driven_result_store_is_single_assignment(tmp_path) -> None:
    tools_path = tmp_path / "tools.json"
    tools_path.write_text(
        json.dumps(
            [
                {
                    "name": "submit_result",
                    "description": "submit",
                    "inputSchema": {"type": "object"},
                }
            ]
        )
    )
    assert load_tools(str(tools_path))[0]["name"] == "submit_result"

    result_path = tmp_path / "result.json"
    result_path.write_text("")
    store = LocalResultStore("run-1", str(result_path))
    accepted = store.accept("submit_result", {"fact": "done"})
    assert accepted["accepted"] is True
    assert json.loads(result_path.read_text())["arguments"] == {"fact": "done"}
    store.accept("submit_result", {"fact": "done"})
    with pytest.raises(ResultToolError, match="different result"):
        store.accept("submit_result", {"fact": "changed"})
