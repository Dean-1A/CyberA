"""Add configured request headers and per-project User-Agent rules.

Two complementary files live under ``<traffic_dir>``:

1. ``_request_headers.json`` (global host-pattern headers, operator-edited)::

    {"hosts": {"*.example.com": {"X-Bug-Bounty": "username"}}}

2. ``_project_headers.json`` (per-project custom User-Agent and headers,
   atomically published by the CyberA server from project settings)::

    {
      "projects": {
        "proj_123": {
          "ua_mode": "append",
          "user_agent": "bugcrowd-handle",
          "headers": {"X-Bug-Bounty": "handle"},
          "hosts": ["mcp.example.com", "*.example.com"]
        }
      }
    }

``example.com`` matches that host only, ``*.example.com`` any subdomain. For
project rules, an empty ``hosts`` list matches every target host the project
contacts. Both files reload automatically when changed; an invalid file keeps
the last valid rules and a missing file adds nothing. Global rules apply first
and project rules override any same-named header. Custom non-UA headers are
skipped on browser CORS preflight (``OPTIONS`` with
``Access-Control-Request-Method``) so cross-origin frontend calls keep working.
"""

import json
import logging
import re
from pathlib import Path

import control_file
from mitmproxy import ctx, http

LOG = logging.getLogger(__name__)
TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
PROJECT_HEADERS_FILE = "_project_headers.json"
UA_MODES = frozenset({"default", "append", "replace"})
FORBIDDEN_PROJECT_HEADERS = frozenset({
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


def target_host(flow) -> str:
    # The browser guard CONNECTs to resolved IPs, so the connection address is
    # not the target's name: use the TLS SNI, else the Host header.
    host = flow.client_conn.sni or flow.request.pretty_host or ""
    return host.strip("[]").lower().rstrip(".")


def host_allowed(host: str, patterns) -> bool:
    return any(
        host.endswith(pattern[1:]) if pattern.startswith("*.") else host == pattern
        for pattern in patterns
    )


def _validate_host_pattern(pattern: str) -> None:
    if (
        not isinstance(pattern, str)
        or not pattern
        or pattern != pattern.lower().rstrip(".")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in pattern)
        or "/" in pattern
        or ":" in pattern
        or "*" in pattern[1:]
        or pattern == "*"
    ):
        raise ValueError("host patterns must be like example.com or *.example.com")
    if pattern.startswith("*.") and len(pattern.split(".")) < 3:
        raise ValueError("a wildcard needs two labels: *.example.com, not *.com")


def _validate_header_value(value: object) -> None:
    if (
        not isinstance(value, str)
        or not value
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise ValueError("header values must be non-empty single-line strings")
    try:
        value.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise ValueError("header values must be HTTP-safe (latin-1)") from exc


def parse(path: Path) -> dict:
    rules = json.loads(path.read_text())["hosts"]
    if not isinstance(rules, dict):
        raise ValueError("hosts must be an object")
    for pattern, headers in rules.items():
        _validate_host_pattern(pattern)
        if not isinstance(headers, dict) or not headers:
            raise ValueError("each host pattern needs a headers object")
        for name, value in headers.items():
            if (
                not isinstance(name, str)
                or not TOKEN.match(name)
                or not isinstance(value, str)
                or "\r" in value
                or "\n" in value
            ):
                raise ValueError("header names must be tokens and values single-line strings")
    return rules


def parse_project_headers(path: Path) -> dict:
    data = json.loads(path.read_text())
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(projects, dict):
        raise ValueError("_project_headers.json must contain a projects object")
    parsed = {}
    for project_id, entry in projects.items():
        if not isinstance(project_id, str) or not project_id or not isinstance(entry, dict):
            raise ValueError("each project entry must map a project id to an object")
        ua_mode = entry.get("ua_mode", "default")
        if ua_mode not in UA_MODES:
            raise ValueError(f"invalid ua_mode: {ua_mode!r}")
        user_agent = entry.get("user_agent")
        if ua_mode == "default":
            if user_agent not in (None, ""):
                raise ValueError("user_agent requires ua_mode append or replace")
            user_agent = None
        else:
            _validate_header_value(user_agent)
        headers = entry.get("headers", {})
        if not isinstance(headers, dict):
            raise ValueError("headers must be an object")
        seen_lower = set()
        for name, value in headers.items():
            if not isinstance(name, str) or not TOKEN.match(name):
                raise ValueError(f"invalid header name: {name!r}")
            lower = name.lower()
            if lower in FORBIDDEN_PROJECT_HEADERS:
                raise ValueError(f"forbidden project header: {name!r}")
            if lower in seen_lower:
                raise ValueError(f"duplicate header name: {name!r}")
            _validate_header_value(value)
            seen_lower.add(lower)
        hosts = entry.get("hosts", [])
        if not isinstance(hosts, list):
            raise ValueError("hosts must be a list")
        for pattern in hosts:
            _validate_host_pattern(pattern)
        parsed[project_id] = {
            "ua_mode": ua_mode,
            "user_agent": user_agent,
            "headers": dict(headers),
            "hosts": list(hosts),
        }
    return parsed


def _apply_user_agent(flow: http.HTTPFlow, ua_mode: str, user_agent: str | None) -> None:
    if ua_mode == "default" or not user_agent:
        return
    marker = user_agent.encode("latin-1")
    fields = flow.request.headers.fields
    if ua_mode == "replace":
        replaced = False
        updated = []
        for name, value in fields:
            if name.lower() == b"user-agent":
                if not replaced:
                    updated.append((name, marker))
                    replaced = True
            else:
                updated.append((name, value))
        if not replaced:
            updated.append((b"User-Agent", marker))
        flow.request.headers.fields = tuple(updated)
        return
    # append mode: preserve existing UA and avoid duplicating the marker.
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


def _is_cors_preflight(flow: http.HTTPFlow) -> bool:
    if (flow.request.method or "").upper() != "OPTIONS":
        return False
    return any(
        name.lower() == b"access-control-request-method"
        for name, _ in flow.request.headers.fields
    )


class HostHeaders:
    def __init__(self):
        self.rules = {}
        self.stamp = None
        self.project_rules = {}
        self.project_stamp = None
        self.control = control_file.View()

    def load(self, loader):
        loader.add_option(
            "request_headers_file", str, "",
            "Host-pattern request headers; defaults to traffic_dir/_request_headers.json.",
        )
        loader.add_option(
            "project_headers_file", str, "",
            "Per-project request headers and UA rules; defaults to traffic_dir/_project_headers.json.",
        )

    def _reload_global(self, traffic_dir: str):
        configured = getattr(ctx.options, "request_headers_file", "")
        path = Path(configured) if configured else (
            Path(traffic_dir) / "_request_headers.json" if traffic_dir else None
        )
        try:
            current = control_file.stamp(path) if path is not None else None
        except OSError as exc:
            stamp = (str(path), exc.errno)
            if stamp != self.stamp:
                LOG.error("cannot read request headers %s: %s", path, exc)
            self.stamp = stamp
            return
        if current is None:
            self.rules, self.stamp = {}, None
            return
        stamp = (str(path), *current)
        if stamp == self.stamp:
            return
        try:
            rules = parse(path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            LOG.error("ignoring invalid request headers %s: %s", path, exc)
            return
        self.rules, self.stamp = rules, stamp
        LOG.info("loaded request headers for %d host patterns", len(rules))

    def _reload_projects(self, traffic_dir: str):
        if traffic_dir:
            try:
                self.control.refresh(Path(traffic_dir) / "_control.json")
            except (OSError, ValueError) as exc:
                LOG.warning("host headers kept its previous control view: %s", exc)
        configured = getattr(ctx.options, "project_headers_file", "")
        path = Path(configured) if configured else (
            Path(traffic_dir) / PROJECT_HEADERS_FILE if traffic_dir else None
        )
        try:
            current = control_file.stamp(path) if path is not None else None
        except OSError as exc:
            stamp = (str(path), exc.errno)
            if stamp != self.project_stamp:
                LOG.error("cannot read project headers %s: %s", path, exc)
            self.project_stamp = stamp
            return
        if current is None:
            self.project_rules, self.project_stamp = {}, None
            return
        stamp = (str(path), *current)
        if stamp == self.project_stamp:
            return
        try:
            rules = parse_project_headers(path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            LOG.error("ignoring invalid project headers %s: %s", path, exc)
            return
        self.project_rules, self.project_stamp = rules, stamp
        LOG.info("loaded project request headers for %d projects", len(rules))

    def _reload(self):
        traffic_dir = getattr(ctx.options, "traffic_dir", "")
        self._reload_global(traffic_dir)
        self._reload_projects(traffic_dir)

    def _project_id(self, flow: http.HTTPFlow) -> str | None:
        peer = flow.client_conn.peername
        if not peer:
            return None
        return self.control.ip_to_project.get(peer[0])

    def requestheaders(self, flow: http.HTTPFlow):
        self._reload()
        host = target_host(flow)
        for pattern, headers in self.rules.items():
            if host_allowed(host, [pattern]):
                for name, value in headers.items():
                    flow.request.headers[name] = value

        project_id = self._project_id(flow)
        rule = self.project_rules.get(project_id) if project_id else None
        if not rule:
            return
        hosts = rule["hosts"]
        if hosts and not host_allowed(host, hosts):
            return
        _apply_user_agent(flow, rule["ua_mode"], rule["user_agent"])
        if rule["headers"] and not _is_cors_preflight(flow):
            for name, value in rule["headers"].items():
                flow.request.headers[name] = value


addons = [HostHeaders()]
