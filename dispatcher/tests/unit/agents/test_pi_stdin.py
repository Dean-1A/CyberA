"""Pinned worker CLI, real JSON stream and resume; local mock model only."""

import json

from test_pi_result_stop import responses_server, run_pi
from test_pi_turn_budget import pinned_pi as pinned_pi_fixture

pinned_pi = pinned_pi_fixture


def test_large_stdin_json_and_resume(pinned_pi, tmp_path):
    prompt = "BEGIN\n" + "中文证据 '\" $(false) `false`\n" * 10000 + "END"
    assert len(prompt.encode()) > 131072
    with responses_server() as (url, requests):
        events = run_pi(pinned_pi, tmp_path, url, stdin_prompt=prompt)
        assert any(e["type"] == "message_end" for e in events)
        session = next((tmp_path / "pi-agent/sessions").rglob("*.jsonl"))
        entries = [json.loads(line) for line in session.read_text().splitlines()]
        users = [
            e["message"] for e in entries if e.get("message", {}).get("role") == "user"
        ]
        assert users[0]["content"][0]["text"] == prompt
        run_pi(
            pinned_pi,
            tmp_path,
            url,
            session=session,
            stdin_prompt="Continue from evidence.",
        )
        assert len(requests) == 2
        assert any(
            i.get("type") == "function_call_output" for i in requests[-1]["input"]
        )
