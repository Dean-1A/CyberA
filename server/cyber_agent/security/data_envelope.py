"""Nonce-framed untrusted data envelopes.

Wraps external/target-controlled text in per-envelope cryptographic nonce
fences after neutralizing any forged markers in the payload so downstream LLM
prompts can distinguish trusted instructions from untrusted observations.

Used for the whole ``<graph>`` working view of every investigation scene
(operator Hints are lifted out, see
``fgs.context.split_operator_hints``) and for agent-recorded risk-coverage gap
text in Decide's context.
"""

from __future__ import annotations

import re
import secrets

_MARKER_RE = re.compile(r"UNTRUSTED_DATA", re.IGNORECASE)
_FIELD_RE = re.compile(r"[^A-Za-z0-9._-]+")


def neutralize(text: str) -> str:
    """Strip any occurrence of the boundary token from untrusted content."""
    return _MARKER_RE.sub("UNTRUSTED_TEXT", text)


class DataEnvelope:
    def __init__(self, *, nonce: str | None = None):
        self.nonce = nonce if nonce is not None else secrets.token_hex(16)

    def wrap(self, field: str, content: str) -> str:
        safe_field = _FIELD_RE.sub("_", field).strip("_") or "data"
        return (
            f"[[UNTRUSTED_DATA nonce={self.nonce} field={safe_field}]]\n"
            f"{neutralize(content)}\n"
            f"[[/UNTRUSTED_DATA nonce={self.nonce}]]"
        )
