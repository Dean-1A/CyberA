"""Run with the isolated mitmproxy dependency; no server dependencies needed."""

from copy import deepcopy

import pytest
from mitmproxy import http
from mitmproxy.test import tflow
from ua_marker import requestheaders


@pytest.mark.parametrize(
    ("ua_fields", "expected"),
    [
        ([], [(b"User-Agent", b"CyberAgent")]),
        ([(b"user-agent", b"")], [(b"user-agent", b"CyberAgent")]),
        (
            [(b"User-Agent", b"Mozilla/5.0")],
            [(b"User-Agent", b"Mozilla/5.0 CyberAgent")],
        ),
        (
            [(b"User-Agent", b"curl/8.0 CyberAgent")],
            [(b"User-Agent", b"curl/8.0 CyberAgent")],
        ),
        (
            [(b"uSeR-aGeNt", b"one"), (b"User-Agent", b"two")],
            [(b"uSeR-aGeNt", b"one CyberAgent"), (b"User-Agent", b"two CyberAgent")],
        ),
    ],
)
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_only_user_agent_changes(monkeypatch, ua_fields, expected, scheme):
    monkeypatch.delenv("CA_EGRESS_UA_MARKER", raising=False)
    flow = tflow.tflow(resp=True)
    flow.request = http.Request.make(
        "POST", f"{scheme}://example.test/path?q=%2F", b'\x00{"data":1}'
    )
    other_fields = [
        (b"Host", b"example.test"),
        (b"Authorization", b"Bearer secret"),
        (b"Cookie", b"session=secret"),
        (b"Accept-Encoding", b"gzip, br"),
        (b"If-None-Match", b'"etag"'),
        (b"If-Modified-Since", b"Wed, 21 Oct 2015 07:28:00 GMT"),
        (b"X-Duplicate", b"one"),
        (b"X-Duplicate", b"two"),
    ]
    flow.request.headers = http.Headers(other_fields + ua_fields)
    before = deepcopy(flow.request.get_state())
    response_before = deepcopy(flow.response.get_state())

    requestheaders(flow)

    expected_state = deepcopy(before)
    expected_state["headers"] = tuple(other_fields + expected)
    assert flow.request.get_state() == expected_state
    assert flow.response.get_state() == response_before
    requestheaders(flow)
    assert flow.request.get_state() == expected_state
    assert flow.response.get_state() == response_before


def test_user_agent_marker_respects_env_override(monkeypatch):
    monkeypatch.setenv("CA_EGRESS_UA_MARKER", "CustomAudit/1.0")
    flow = tflow.tflow()
    flow.request.headers = http.Headers([(b"User-Agent", b"curl/8.0")])
    requestheaders(flow)
    assert flow.request.headers.fields == ((b"User-Agent", b"curl/8.0 CustomAudit/1.0"),)

    monkeypatch.setenv("CA_EGRESS_UA_MARKER", "   ")
    flow2 = tflow.tflow()
    flow2.request.headers = http.Headers([])
    requestheaders(flow2)
    assert flow2.request.headers.fields == ((b"User-Agent", b"CyberAgent"),)
