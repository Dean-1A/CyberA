"""Gateway-level Scope & Policy Enforcer.

Enforces namespace-level intercept rules (allow overrides block) and
per-project versioned scope/safety policies directly inside the recording
egress gateway at both ``http_connect`` and ``requestheaders`` hooks:

- Global ``intercept_rules``: domain suffixes and CIDRs (``allow`` overrides ``block``).
- Per-project ``in_scope`` domains/CIDRs: when ``enforce_scope`` is True, any
  host outside ``in_scope`` is refused locally with HTTP 403 JSON.
- Per-project ``out_of_scope`` domain/CIDR exclusions.
- Per-project ``forbidden_paths`` prefix or regex deny list.
- Per-project ``write_protection``: blocks mutating HTTP methods
  (POST/PUT/PATCH/DELETE) against protected authentication or account-mutation
  paths (e.g. ``/logout``, ``/password``, ``/delete-account``) while still
  allowing safe reads (GET/HEAD/OPTIONS).

Hot-reloads ``<traffic_dir>/_control.json`` (client IP attribution and
``ignore_hosts`` bypass) and ``<traffic_dir>/_scope_policy.json`` using
``control_file.stamp`` so updates apply without restarting the gateway. Invalid
files keep the previous valid policy in force.
"""

import asyncio
import ipaddress
import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import control_file
from traffic_store import UNATTRIBUTED

try:
    from mitmproxy import ctx, http
except ImportError:  # Allows pure unit tests without mitmproxy installed.
    ctx = None
    http = None

LOG = logging.getLogger(__name__)
RELOAD_SECONDS = 2
SCOPE_POLICY_FILE = "_scope_policy.json"
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_REGEX_META_CHARS = frozenset("^$*+?[](){}|\\")


class _SyntheticResponse:
    """Fallback HTTP response object when mitmproxy is not installed in unit tests."""

    def __init__(self, status_code, content, headers):
        self.status_code = status_code
        self.content = content
        self.headers = dict(headers)

    @property
    def text(self):
        return self.content.decode("utf-8", errors="replace")


def make_response(status_code, payload, *, reason=None):
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
    }
    if reason:
        headers["X-CyberAgent-Scope-Blocked"] = reason
    if http is not None:
        return http.Response.make(status_code, body, headers)
    return _SyntheticResponse(status_code, body, headers)


def normalize_host(host):
    """Canonical lowercase hostname or IP string (IPv4-mapped IPv6 folded)."""
    raw = str(host or "").strip().strip("[]").rstrip(".")
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw)
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return str(addr)
    except ValueError:
        try:
            return raw.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return raw.lower()


def _parse_ip(host):
    if not host:
        return None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _parse_networks(values, label):
    if not isinstance(values, list):
        raise ValueError(f"{label} must be a list of CIDRs")
    networks = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} entries must be non-empty strings")
        try:
            networks.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid CIDR in {label}: {item!r}") from exc
    return tuple(networks)


def _parse_domains(values, label):
    if not isinstance(values, list):
        raise ValueError(f"{label} must be a list of domain patterns")
    domains = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} entries must be non-empty strings")
        cleaned = item.strip().lower().rstrip(".")
        if cleaned.startswith("*."):
            base = cleaned[2:]
            if not base or "*" in base:
                raise ValueError(f"invalid domain pattern in {label}: {item!r}")
            domains.append("*." + normalize_host(base))
        else:
            if "*" in cleaned:
                raise ValueError(f"invalid domain pattern in {label}: {item!r}")
            domains.append(normalize_host(cleaned))
    return tuple(domains)


def domain_matches(host, patterns):
    """Match normalized ``host`` against exact/suffix or ``*.domain`` patterns."""
    if not host or not patterns:
        return False
    for pattern in patterns:
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]):
                return True
        elif host == pattern or host.endswith("." + pattern):
            return True
    return False


def ip_matches(address, networks):
    if address is None or not networks:
        return False
    return any(address.version == net.version and address in net for net in networks)


@dataclass(frozen=True)
class _PathMatcher:
    raw: str
    is_regex: bool
    prefix: str = ""
    regex: object = None


def _compile_path_matchers(values, label, *, case_insensitive=False):
    if not isinstance(values, list):
        raise ValueError(f"{label} must be a list of path rules")
    flags = re.IGNORECASE if case_insensitive else 0
    compiled = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} entries must be non-empty strings")
        rule = item.strip()
        explicit_regex = rule.startswith("re:")
        pattern = rule[3:] if explicit_regex else rule
        is_regex = explicit_regex or any(ch in _REGEX_META_CHARS for ch in pattern)
        if is_regex:
            try:
                compiled.append(
                    _PathMatcher(raw=rule, is_regex=True, regex=re.compile(pattern, flags))
                )
            except re.error as exc:
                raise ValueError(f"invalid regex in {label}: {rule!r}") from exc
        else:
            normalized = pattern if pattern.startswith("/") else "/" + pattern
            compiled.append(
                _PathMatcher(
                    raw=rule,
                    is_regex=False,
                    prefix=normalized.lower() if case_insensitive else normalized,
                )
            )
    return tuple(compiled)


def _clean_path(path):
    raw = str(path or "/").partition("?")[0].partition("#")[0].strip()
    if not raw:
        return "/"
    return raw if raw.startswith("/") else "/" + raw


def _matches_forbidden_path(clean_path, matchers):
    for matcher in matchers:
        if matcher.is_regex:
            if matcher.regex.search(clean_path):
                return matcher.raw
        else:
            prefix = matcher.prefix
            if prefix == "/":
                return matcher.raw
            if prefix.endswith("/"):
                if clean_path.startswith(prefix):
                    return matcher.raw
            elif clean_path == prefix or clean_path.startswith(prefix + "/"):
                return matcher.raw
    return None


def _matches_write_protection(clean_path, matchers):
    lowered = clean_path.lower()
    for matcher in matchers:
        if matcher.is_regex:
            if matcher.regex.search(clean_path):
                return matcher.raw
        else:
            prefix = matcher.prefix.rstrip("/")
            if not prefix:
                return matcher.raw
            if (
                lowered == prefix
                or lowered.startswith(prefix + "/")
                or lowered.endswith(prefix)
                or (prefix + "/") in lowered
            ):
                return matcher.raw
    return None


@dataclass(frozen=True)
class InterceptRules:
    allow_domains: tuple = ()
    allow_cidrs: tuple = ()
    block_domains: tuple = ()
    block_cidrs: tuple = ()


@dataclass(frozen=True)
class ProjectPolicy:
    policy_version: int = 1
    policy_sha256: str = ""
    enforce_scope: bool = True
    in_scope_domains: tuple = ()
    in_scope_cidrs: tuple = ()
    out_of_scope_domains: tuple = ()
    out_of_scope_cidrs: tuple = ()
    forbidden_paths: tuple = ()
    write_protection_enabled: bool = False
    write_protection_paths: tuple = ()


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    policy_version: int | None = None
    detail: str = ""
    matched_rule: str | None = None


def parse_scope_policy_data(data):
    """Parse and validate decoded ``_scope_policy.json`` data."""
    if not isinstance(data, dict):
        raise ValueError("_scope_policy.json root must be an object")

    raw_intercept = data.get("intercept_rules") or {}
    if not isinstance(raw_intercept, dict):
        raise ValueError("intercept_rules must be an object")
    raw_allow = raw_intercept.get("allow") or {}
    raw_block = raw_intercept.get("block") or {}
    if not isinstance(raw_allow, dict) or not isinstance(raw_block, dict):
        raise ValueError("intercept_rules.allow and intercept_rules.block must be objects")
    intercept = InterceptRules(
        allow_domains=_parse_domains(raw_allow.get("domain_suffix", []), "intercept.allow.domain_suffix"),
        allow_cidrs=_parse_networks(raw_allow.get("cidr", []), "intercept.allow.cidr"),
        block_domains=_parse_domains(raw_block.get("domain_suffix", []), "intercept.block.domain_suffix"),
        block_cidrs=_parse_networks(raw_block.get("cidr", []), "intercept.block.cidr"),
    )

    raw_projects = data.get("projects") or {}
    if not isinstance(raw_projects, dict):
        raise ValueError("projects must be an object")
    projects = {}
    for project_id, entry in raw_projects.items():
        if not isinstance(project_id, str) or not project_id or not isinstance(entry, dict):
            raise ValueError("each project policy entry must map a project id to an object")
        version = entry.get("policy_version", 1)
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ValueError(f"invalid policy_version for {project_id}: {version!r}")
        enforce_raw = entry.get("enforce_scope", entry.get("enforce_gateway_scope", True))
        if not isinstance(enforce_raw, bool):
            raise ValueError(f"enforce_scope must be bool for {project_id}")
        wp_paths = _compile_path_matchers(
            entry.get("write_protection_paths", []),
            f"projects.{project_id}.write_protection_paths",
            case_insensitive=True,
        )
        wp_enabled_raw = entry.get("write_protection_enabled")
        if wp_enabled_raw is None:
            wp_enabled = bool(wp_paths)
        elif isinstance(wp_enabled_raw, bool):
            wp_enabled = wp_enabled_raw
        else:
            raise ValueError(f"write_protection_enabled must be bool for {project_id}")

        projects[project_id] = ProjectPolicy(
            policy_version=version,
            policy_sha256=str(entry.get("policy_sha256") or ""),
            enforce_scope=enforce_raw,
            in_scope_domains=_parse_domains(
                entry.get("in_scope_domains", []), f"projects.{project_id}.in_scope_domains"
            ),
            in_scope_cidrs=_parse_networks(
                entry.get("in_scope_cidrs", []), f"projects.{project_id}.in_scope_cidrs"
            ),
            out_of_scope_domains=_parse_domains(
                entry.get("out_of_scope_domains", []), f"projects.{project_id}.out_of_scope_domains"
            ),
            out_of_scope_cidrs=_parse_networks(
                entry.get("out_of_scope_cidrs", []), f"projects.{project_id}.out_of_scope_cidrs"
            ),
            forbidden_paths=_compile_path_matchers(
                entry.get("forbidden_paths", []),
                f"projects.{project_id}.forbidden_paths",
                case_insensitive=False,
            ),
            write_protection_enabled=wp_enabled,
            write_protection_paths=wp_paths,
        )
    return intercept, projects


def parse_scope_policy(path):
    """Read and validate ``_scope_policy.json`` from disk."""
    return parse_scope_policy_data(json.loads(Path(path).read_text()))


@dataclass
class PolicyEvaluator:
    """Pure scope and safety policy evaluator with per-project block counters."""

    intercept: InterceptRules = field(default_factory=InterceptRules)
    projects: dict = field(default_factory=dict)
    blocked_counts: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data):
        intercept, projects = parse_scope_policy_data(data)
        return cls(intercept=intercept, projects=projects)

    @classmethod
    def from_file(cls, path):
        intercept, projects = parse_scope_policy(path)
        return cls(intercept=intercept, projects=projects)

    def _is_ignored(self, host, ignore_hosts):
        if not host or not ignore_hosts:
            return False
        normalized = []
        for item in ignore_hosts:
            if not isinstance(item, str) or not item.strip():
                continue
            cleaned = item.strip().lower().rstrip(".")
            if cleaned.startswith("*."):
                normalized.append("*." + normalize_host(cleaned[2:]))
            else:
                normalized.append(normalize_host(cleaned))
        return any(
            host.endswith(pattern[1:]) if pattern.startswith("*.") else host == pattern
            for pattern in normalized
        )

    def evaluate(
        self,
        project_id,
        host,
        *,
        method="GET",
        path="/",
        ignore_hosts=(),
        check_path=True,
    ):
        norm_host = normalize_host(host)
        if self._is_ignored(norm_host, ignore_hosts):
            return Decision(allowed=True, reason="ignore_host")

        address = _parse_ip(norm_host)
        policy = self.projects.get(project_id) if project_id else None
        policy_version = policy.policy_version if policy is not None else None

        # 1. Global namespace intercept rules (allow overrides block).
        intercept_allowed = domain_matches(norm_host, self.intercept.allow_domains) or ip_matches(
            address, self.intercept.allow_cidrs
        )
        if not intercept_allowed:
            intercept_blocked = domain_matches(
                norm_host, self.intercept.block_domains
            ) or ip_matches(address, self.intercept.block_cidrs)
            if intercept_blocked:
                return Decision(
                    allowed=False,
                    reason="intercept_blocked",
                    policy_version=policy_version,
                    detail=f"host {norm_host} blocked by global intercept rule",
                )

        # 2. Per-project policy (fail closed for managed projects missing a synced policy).
        if policy is None:
            if project_id is not None and project_id != "":
                return Decision(
                    allowed=False,
                    reason="policy_unsynced",
                    detail=f"no synced scope policy available for project {project_id}",
                )
            return Decision(allowed=True, reason="no_project_policy")

        # 2a. Explicit out_of_scope exclusions always deny.
        if domain_matches(norm_host, policy.out_of_scope_domains) or ip_matches(
            address, policy.out_of_scope_cidrs
        ):
            return Decision(
                allowed=False,
                reason="out_of_scope",
                policy_version=policy.policy_version,
                detail=f"host {norm_host} matches project out_of_scope exclusion",
            )

        # 2b. Strict in_scope enforcement.
        if policy.enforce_scope:
            # Browser-guard CONNECT may arrive with a literal IP before TLS SNI
            # or HTTP Host is available. Explicit IP/CIDR blocks above were
            # already enforced; defer domain-only scope checks to requestheaders.
            if (
                not check_path
                and address is not None
                and policy.in_scope_domains
                and not policy.in_scope_cidrs
            ):
                return Decision(
                    allowed=True,
                    reason="defer_ip_connect_to_sni",
                    policy_version=policy.policy_version,
                )
            in_scope = domain_matches(norm_host, policy.in_scope_domains) or ip_matches(
                address, policy.in_scope_cidrs
            )
            if not in_scope:
                return Decision(
                    allowed=False,
                    reason="out_of_scope",
                    policy_version=policy.policy_version,
                    detail=f"host {norm_host} is outside project in_scope boundary",
                )

        if not check_path:
            return Decision(allowed=True, reason="allowed", policy_version=policy.policy_version)

        clean = _clean_path(path)

        # 2c. Forbidden paths deny list (prefix or regex).
        matched_forbidden = _matches_forbidden_path(clean, policy.forbidden_paths)
        if matched_forbidden is not None:
            return Decision(
                allowed=False,
                reason="forbidden_path",
                policy_version=policy.policy_version,
                detail=f"path {clean} matches forbidden_paths rule {matched_forbidden}",
                matched_rule=matched_forbidden,
            )

        # 2d. Write protection on auth/account-mutation paths.
        upper_method = str(method or "GET").upper()
        if (
            policy.write_protection_enabled
            and policy.write_protection_paths
            and upper_method in MUTATING_METHODS
        ):
            matched_wp = _matches_write_protection(clean, policy.write_protection_paths)
            if matched_wp is not None:
                return Decision(
                    allowed=False,
                    reason="write_protection",
                    policy_version=policy.policy_version,
                    detail=(
                        f"{upper_method} {clean} blocked by write_protection rule {matched_wp}"
                    ),
                    matched_rule=matched_wp,
                )

        return Decision(allowed=True, reason="allowed", policy_version=policy.policy_version)

    def record_block(self, project_id, reason):
        key = project_id or UNATTRIBUTED
        bucket = self.blocked_counts.setdefault(key, {})
        bucket[reason] = bucket.get(reason, 0) + 1

    def blocked_count(self, project_id=None, reason=None):
        if project_id is not None:
            bucket = self.blocked_counts.get(project_id, {})
            if reason is not None:
                return bucket.get(reason, 0)
            return sum(bucket.values())
        if reason is not None:
            return sum(bucket.get(reason, 0) for bucket in self.blocked_counts.values())
        return sum(sum(bucket.values()) for bucket in self.blocked_counts.values())


def _target_host(flow):
    sni = getattr(flow.client_conn, "sni", None)
    req = flow.request
    host = sni or getattr(req, "pretty_host", None) or getattr(req, "host", "")
    return normalize_host(host)


class ScopeEnforcerAddon:
    """mitmproxy addon enforcing global intercept rules and versioned project policies."""

    def __init__(self, evaluator=None, *, reload_seconds=RELOAD_SECONDS, clock=time.monotonic):
        self.evaluator = evaluator or PolicyEvaluator()
        self.control = control_file.View()
        self.policy_stamp = None
        self.watcher = None
        self._traffic_dir = None
        self._reload_seconds = reload_seconds
        self._clock = clock
        self._last_reload_check = None

    @property
    def blocked_counts(self):
        return self.evaluator.blocked_counts

    def blocked_count(self, project_id=None, reason=None):
        return self.evaluator.blocked_count(project_id=project_id, reason=reason)

    def configure(self, updated):
        if "traffic_dir" in updated and ctx is not None and ctx.options.traffic_dir:
            self.reload()

    def running(self):
        if ctx is not None and ctx.options.traffic_dir and self.watcher is None:
            self.watcher = asyncio.get_running_loop().create_task(self._watch())

    def done(self):
        watcher = self.watcher
        self.watcher = None
        if watcher is not None and not watcher.done():
            watcher.cancel()

    async def _watch(self):
        while True:
            await asyncio.sleep(self._reload_seconds)
            self.reload()

    def reload(self, traffic_dir=None):
        root = (
            traffic_dir
            or (ctx.options.traffic_dir if ctx is not None else None)
            or self._traffic_dir
        )
        if not root:
            return
        self._traffic_dir = Path(root)
        self._last_reload_check = self._clock()
        try:
            self.control.refresh(self._traffic_dir / "_control.json")
        except (OSError, ValueError) as exc:
            LOG.warning("scope enforcer kept its previous control view: %s", exc)
        path = self._traffic_dir / SCOPE_POLICY_FILE
        current = control_file.stamp(path)
        if current == self.policy_stamp:
            return
        if current is None:
            self.evaluator.intercept = InterceptRules()
            self.evaluator.projects = {}
            self.policy_stamp = None
            return
        try:
            intercept, projects = parse_scope_policy(path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            LOG.warning("scope enforcer kept its previous policy: %s", exc)
            return
        self.evaluator.intercept = intercept
        self.evaluator.projects = projects
        self.policy_stamp = current
        LOG.info("loaded gateway scope policy for %d projects", len(projects))

    def _maybe_reload(self):
        now = self._clock()
        if (
            self.policy_stamp is None
            or self._last_reload_check is None
            or (now - self._last_reload_check) >= self._reload_seconds
        ):
            self.reload()

    def _project_id(self, flow):
        peer = getattr(flow.client_conn, "peername", None)
        if not peer:
            return None
        return self.control.ip_to_project.get(peer[0])

    def _enforce(self, flow, *, check_path):
        if getattr(flow, "response", None) is not None:
            return
        self._maybe_reload()
        project_id = self._project_id(flow)
        host = _target_host(flow)
        method = getattr(flow.request, "method", "GET")
        path = getattr(flow.request, "path", "/")
        decision = self.evaluator.evaluate(
            project_id,
            host,
            method=method,
            path=path,
            ignore_hosts=self.control.ignore_hosts,
            check_path=check_path,
        )
        if decision.allowed:
            return
        self.evaluator.record_block(project_id, decision.reason)
        payload = {
            "error": decision.reason,
            "policy_version": decision.policy_version,
            "detail": decision.detail,
        }
        flow.response = make_response(403, payload, reason=decision.reason)
        flow.metadata["scope_blocked"] = {
            "reason": decision.reason,
            "policy_version": decision.policy_version,
        }

    def http_connect(self, flow):
        self._enforce(flow, check_path=False)

    def requestheaders(self, flow):
        self._enforce(flow, check_path=True)


addons = [ScopeEnforcerAddon()]
