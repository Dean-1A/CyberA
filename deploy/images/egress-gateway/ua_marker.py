"""Append the audit marker without changing other HTTP fields."""

import os

from mitmproxy import http

DEFAULT_UA_MARKER = "CyberAgent"


def _ua_marker() -> bytes:
    marker = os.environ.get("CA_EGRESS_UA_MARKER", DEFAULT_UA_MARKER).strip()
    marker = marker.replace("\r", "").replace("\n", "")
    return (marker or DEFAULT_UA_MARKER).encode("latin-1", "ignore") or DEFAULT_UA_MARKER.encode("ascii")


def requestheaders(flow: http.HTTPFlow) -> None:
    # Not the request hook: a streamed upload has sent its headers by then.
    # Preserve repeated UA fields and their original header-name casing as well.
    marker = _ua_marker()
    fields = flow.request.headers.fields
    found = False
    updated = []
    for name, value in fields:
        if name.lower() == b"user-agent":
            found = True
            if marker not in value:
                value = value + b" " + marker if value else marker
        updated.append((name, value))
    if not found:
        updated.append((b"User-Agent", marker))
    flow.request.headers.fields = tuple(updated)
