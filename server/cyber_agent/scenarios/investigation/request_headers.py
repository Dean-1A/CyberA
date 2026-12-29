"""Per-project custom User-Agent and request headers published to the egress gateway.

Some bug bounty programs require researcher traffic to carry a specific User-Agent
substring (e.g. ``bugcrowd``) or custom identification header (e.g.
``X-Bug-Bounty: <handle>``). The server stores each DAST project's configuration
in ``investigation_projects.egress_headers_json`` and atomically publishes active
projects to ``<CYBER_AGENT_TRAFFIC_DIR>/_project_headers.json``; the gateway
reloads it within seconds so updates take effect for running work without
recreating workers.
"""

from __future__ import annotations

import logging
import re
from typing import Literal

from pydantic import Field, field_validator, model_validator
from sqlalchemy import select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation.models import StrictModel

LOG = logging.getLogger(__name__)
HEADERS_FILE = "_project_headers.json"
UaMode = Literal["default", "append", "replace"]

HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
MAX_HEADERS = 16
MAX_HEADER_NAME_LEN = 128
MAX_HEADER_VALUE_LEN = 1024
MAX_UA_LEN = 512
MAX_HOSTS = 64

# Managed, hop-by-hop, or framing headers that must not be overwritten here.
# User-Agent has its own explicit ua_mode/user_agent fields.
FORBIDDEN_HEADERS = frozenset({
    "authorization",
    "connection",
    "content-length",
    "cookie",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "x-cyberagent-identity",
})


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _normalize_host_pattern(raw: str) -> str:
    pattern = raw.strip().lower().rstrip(".")
    if (
        not pattern
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in pattern)
        or "/" in pattern
        or ":" in pattern
        or "*" in pattern[1:]
    ):
        raise ValueError("host patterns must be like example.com or *.example.com")
    if pattern.startswith("*.") and len(pattern.split(".")) < 3:
        raise ValueError("a wildcard needs at least two labels: *.example.com, not *.com")
    if pattern == "*":
        raise ValueError("host patterns must be like example.com or *.example.com")
    return pattern


class EgressHeadersConfig(StrictModel):
    """Per-project User-Agent and custom request headers for recorded DAST egress."""

    ua_mode: UaMode = "default"
    user_agent: str | None = Field(default=None, max_length=MAX_UA_LEN)
    headers: dict[str, str] = Field(default_factory=dict)
    hosts: list[str] = Field(default_factory=list, max_length=MAX_HOSTS)

    @field_validator("user_agent")
    @classmethod
    def clean_user_agent(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if _has_control_chars(cleaned):
            raise ValueError("user_agent must be a single-line printable string")
        try:
            cleaned.encode("latin-1")
        except UnicodeEncodeError as exc:
            raise ValueError("user_agent must contain HTTP-safe characters") from exc
        return cleaned

    @field_validator("headers")
    @classmethod
    def clean_headers(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > MAX_HEADERS:
            raise ValueError(f"at most {MAX_HEADERS} custom headers are allowed")
        cleaned: dict[str, str] = {}
        seen_lower: set[str] = set()
        for raw_name, raw_val in value.items():
            name = raw_name.strip()
            if (
                not name
                or len(name) > MAX_HEADER_NAME_LEN
                or not HEADER_NAME_RE.match(name)
            ):
                raise ValueError(f"invalid header name: {raw_name!r}")
            lower = name.lower()
            if lower in FORBIDDEN_HEADERS:
                raise ValueError(f"header {name!r} cannot be configured via egress_headers")
            if lower in seen_lower:
                raise ValueError(f"duplicate header name (case-insensitive): {name!r}")
            if not isinstance(raw_val, str):
                raise ValueError(f"header {name!r} value must be a string")
            val = raw_val.strip()
            if not val or len(val) > MAX_HEADER_VALUE_LEN or _has_control_chars(val):
                raise ValueError(f"header {name!r} value must be a non-empty single-line string")
            try:
                val.encode("latin-1")
            except UnicodeEncodeError as exc:
                raise ValueError(f"header {name!r} value must contain HTTP-safe characters") from exc
            seen_lower.add(lower)
            cleaned[name] = val
        return cleaned

    @field_validator("hosts")
    @classmethod
    def clean_hosts(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            pattern = _normalize_host_pattern(item)
            if pattern not in cleaned:
                cleaned.append(pattern)
        return cleaned

    @model_validator(mode="after")
    def check_ua_consistency(self) -> EgressHeadersConfig:
        if self.ua_mode == "default" and self.user_agent is not None:
            raise ValueError("user_agent requires ua_mode to be 'append' or 'replace'")
        if self.ua_mode != "default" and not self.user_agent:
            raise ValueError("user_agent is required when ua_mode is 'append' or 'replace'")
        return self

    def is_empty(self) -> bool:
        return self.ua_mode == "default" and not self.user_agent and not self.headers


def normalize(raw) -> dict:
    """Return the normalized API dict for a stored DB value (or defaults when NULL)."""
    if not raw:
        return {
            "ua_mode": "default",
            "user_agent": None,
            "headers": {},
            "hosts": [],
        }
    return EgressHeadersConfig.model_validate(raw).model_dump(mode="json")


def to_storage(value) -> dict | None:
    """Return the compact JSON dict for DB storage, or None when inactive."""
    if value is None:
        return None
    parsed = (
        value
        if isinstance(value, EgressHeadersConfig)
        else EgressHeadersConfig.model_validate(value)
    )
    if parsed.is_empty():
        return None
    return parsed.model_dump(mode="json")


def publish(conn):
    """Rewrite the gateway's per-project headers map from the database."""
    from cyber_agent.scenarios.investigation.traffic import publish_json, root

    directory = root()
    if directory is None:
        return None
    projects = t.investigation_projects
    rows = conn.execute(
        select(projects.c.project_id, projects.c.egress_headers_json)
        .where(projects.c.egress_headers_json.is_not(None))
        .order_by(projects.c.project_id)
    ).all()
    project_map = {}
    for project_id, raw in rows:
        try:
            stored = to_storage(raw)
        except Exception as exc:
            LOG.warning("skipping invalid egress_headers for %s: %s", project_id, exc)
            continue
        if stored is not None:
            project_map[project_id] = stored
    payload = {"projects": project_map}
    return payload if publish_json(directory / HEADERS_FILE, payload) else None


def republish(database):
    """Rewrite the map from committed rows on a fresh connection."""
    from cyber_agent.scenarios.investigation.traffic import root

    if root() is None:
        return
    try:
        with database.connection() as conn:
            publish(conn)
    except Exception as exc:  # a stale map must never stop the server or a request
        LOG.warning("could not publish project request headers: %s", exc)
