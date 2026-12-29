from __future__ import annotations

import json

import pytest

from agent_dispatcher.agents.pi.driver import PiDriver
from tests.fixtures.executor import parse_events

PROXY_WARNING = (
    "(node:3746) [UNDICI-EHPA] Warning: EnvHttpProxyAgent is experimental, "
    "expect them to change at any time."
)
TRACE_HINT = "(Use `node --trace-warnings ...` to show where the warning was created)"


@pytest.mark.parametrize("hint", ["", TRACE_HINT, TRACE_HINT.replace("node ", "node:3746 ")])
def test_proxy_warning_is_not_an_error(hint) -> None:
    stderr = PROXY_WARNING + ("\n" + hint if hint else "")
    events = parse_events(PiDriver(), "", stderr)
    assert [(event.kind, event.is_error, event.content) for event in events] == [
        ("warning", False, stderr),
    ]


def test_proxy_warning_preserves_adjacent_errors_across_chunks() -> None:
    parser = PiDriver().event_parser(None)
    stderr = "Error: before\n" + PROXY_WARNING + "\n" + TRACE_HINT + "\nError: after"
    for offset in range(0, len(stderr), 17):
        assert parser.feed("", stderr[offset:offset + 17]) == []
    events = parser.finish()
    assert [(event.kind, event.is_error, event.content) for event in events] == [
        ("error", True, "Error: before"),
        ("warning", False, PROXY_WARNING + "\n" + TRACE_HINT),
        ("error", True, "Error: after"),
    ]
    parser.acknowledge(len(events))
    assert parser.finish() == []


@pytest.mark.parametrize("stderr", [
    "Error: fetch failed\n    at request (client.js:10:2)",
    "(node:3746) [OTHER] Warning: something else",
    PROXY_WARNING.replace("Warning:", "Error:"),
    TRACE_HINT + "\nError: fetch failed",
])
def test_unrecognized_stderr_remains_an_error(stderr) -> None:
    events = parse_events(PiDriver(), "", stderr)
    assert [(event.kind, event.is_error, event.content) for event in events] == [
        ("error", True, stderr),
    ]


def test_pi_stream_parser_emits_complete_lines_once() -> None:
    parser = PiDriver().event_parser(None)
    first = parser.feed(
        '{"type":"session","id":"sess-live"}\n'
        '{"type":"message_end","message":{"role":"assistant",',
        "",
    )
    assert first == []
    assert parser.session_id == "sess-live"

    second = parser.feed(
        '"content":[{"type":"text","text":"hello"}],'
        '"usage":{"input":10,"output":2,"cacheRead":90}}}\n',
        "",
    )
    assert len(second) == 1
    assert second[0].content == "hello"
    assert second[0].usage is not None
    assert second[0].usage.cache_read_tokens == 90
    assert parser.feed("", "") == second
    parser.acknowledge(len(second))
    assert parser.feed("", "") == []
    assert parser.finish() == []


def test_pi_preserves_call_ids_usage_and_retry_phase() -> None:
    stdout = "\n".join(
        [
            json.dumps(
                {
                    "type": "auto_retry_end",
                    "attempt": 2,
                    "success": False,
                    "finalError": "chat_admission_busy",
                }
            ),
            json.dumps(
                {
                    "type": "tool_execution_start",
                    "toolCallId": "call-1",
                    "toolName": "read",
                    "args": {"path": "parser.c"},
                }
            ),
            json.dumps(
                {
                    "type": "tool_execution_end",
                    "toolCallId": "call-1",
                    "toolName": "read",
                    "result": {"content": "ok"},
                    "isError": False,
                }
            ),
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "done"}],
                        "usage": {
                            "input": 100,
                            "output": 20,
                            "cacheRead": 400,
                            "cacheWrite": 10,
                        },
                    },
                }
            ),
        ]
    )

    events = parse_events(PiDriver(), stdout, "")

    assert events[0].kind == "phase"
    assert events[1].call_id == events[2].call_id == "call-1"
    assert events[1].agent_id == events[2].agent_id == "pi:root"
    assert events[3].usage is not None
    assert events[3].usage.input_tokens == 100
    assert events[3].usage.cache_read_tokens == 400


def test_usage_only_events_are_not_reasoning() -> None:
    cases = [
        (PiDriver(), {"type": "message_end", "message": {
            "role": "assistant", "content": [],
            "usage": {"input": 100, "output": 20},
        }}),
    ]
    for driver, envelope in cases:
        events = parse_events(driver, json.dumps(envelope), "")
        assert len(events) == 1
        assert events[0].kind == "phase"
        assert json.loads(events[0].content) == {"phase": "usage"}
        assert events[0].usage is not None
        assert events[0].usage.input_tokens == 100
        assert events[0].usage.output_tokens == 20
