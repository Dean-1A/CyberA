"""Gateway-level Noise Governor: passive WAF backoff plus opt-in project pacing.

Passive backoff is always on. Traffic runs at full speed until a target answers
429, 503 with Retry-After, or a response carrying an explicit WAF block marker
header; only then does the gateway hold that (project, host:port) back, and a
normal response restores full speed. Active pacing (token bucket + concurrency
caps) runs only for projects whose operator picked ``quiet`` or ``balanced``;
the CyberA server publishes that choice to ``<traffic_dir>/_noise.json``.

Waiting is bounded: no request is held longer than ``MAX_WAIT_SECONDS`` in
total (bounded wait cap); past it the request goes out unpaced. The
governor never answers, rewrites or fails a request, so the Agent only ever
sees the target's own responses, a little later.
"""

import asyncio
import ipaddress
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import UTC
from email.utils import parsedate_to_datetime
from pathlib import Path
from uuid import uuid4

import control_file
from traffic_store import UNATTRIBUTED

try:
    from mitmproxy import ctx
except ImportError:  # Allows pure unit tests without mitmproxy installed.
    ctx = None

LOG = logging.getLogger(__name__)
RELOAD_SECONDS = 2
NOISE_FILE = "_noise.json"
TELEMETRY_FILE = "_noise_telemetry.json"
MAX_TELEMETRY_PREFIXES = 512
MAX_WAIT_SECONDS = 30.0
BASE_BACKOFF_SECONDS = 2.0
# Explicit WAF block markers only; a bare 403 is an ordinary probe result.
WAF_BLOCK_HEADERS = ("cf-mitigated", "x-amzn-waf-action", "x-sucuri-block")
_DYNAMIC_SEGMENT_RE = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{16,}|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)


@dataclass(frozen=True)
class PacingProfile:
    name: str
    rps: float
    burst: int
    max_per_host: int
    max_global: int


PROFILES = {
    "quiet": PacingProfile("quiet", rps=2.0, burst=4, max_per_host=1, max_global=8),
    "balanced": PacingProfile("balanced", rps=5.0, burst=8, max_per_host=2, max_global=16),
}


def host_key(host, port=None, scheme=None):
    """Canonical ``host:port`` bucket: case-folded, trailing dot dropped, IDNA
    hostnames, IPv4-mapped IPv6 folded to IPv4, the default port made explicit."""
    raw = str(host or "").strip().strip("[]").rstrip(".")
    try:
        address = ipaddress.ip_address(raw)
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        name = f"[{address}]" if address.version == 6 else str(address)
    except ValueError:
        try:
            name = raw.encode("idna").decode("ascii").lower()
        except UnicodeError:
            name = raw.lower()
    if port is None:
        port = 443 if (scheme or "").lower() == "https" else 80
    return f"{name}:{int(port)}"


def parse_retry_after(header_value, *, now_wall=None, max_backoff=MAX_WAIT_SECONDS):
    """Parse HTTP Retry-After (delta-seconds or HTTP-date), clamped to [0.5, max_backoff]."""
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            dt = parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        now = time.time() if now_wall is None else now_wall
        seconds = dt.timestamp() - now
    if seconds != seconds:  # NaN
        return None
    return min(max(seconds, 0.5), max_backoff)


def path_prefix(path, *, max_segments=2):
    """Bucket a request path to a bounded prefix (e.g. ``/api/v1``)."""
    raw = str(path or "/").partition("?")[0].partition("#")[0].strip()
    if not raw or raw == "/":
        return "/"
    segments = [seg for seg in raw.split("/") if seg]
    if not segments:
        return "/"
    normalized = [
        ":id" if _DYNAMIC_SEGMENT_RE.match(seg) else seg
        for seg in segments[:max_segments]
    ]
    return "/" + "/".join(normalized)


def is_waf_block(headers):
    """Whether response headers contain an explicit WAF block marker."""
    names = {str(name).lower() for name in headers}
    return any(marker in names for marker in WAF_BLOCK_HEADERS)


def backoff_signal(status_code, headers):
    """Whether a response asks the client to slow down: 429, 503 with
    Retry-After, or an explicit WAF block marker header."""
    names = {str(name).lower() for name in headers}
    if status_code == 429:
        return True
    if status_code == 503 and "retry-after" in names:
        return True
    return any(marker in names for marker in WAF_BLOCK_HEADERS)


@dataclass
class _HostState:
    not_before: float = 0.0
    streak: int = 0
    tokens: float | None = None  # filled to the burst on first paced use
    last_refill: float = 0.0
    full_at: float = 0.0
    semaphores: dict = field(default_factory=dict)
    acquiring: int = 0


def _has_active_waiters(sem):
    waiters = getattr(sem, "_waiters", None)
    if not waiters:
        return False
    return any(not waiter.done() for waiter in waiters)


def _write_telemetry_atomic(target: Path, payload: dict) -> bool:
    staged = target.with_name(f".{target.name}.{os.getpid()}.{uuid4().hex[:8]}.tmp")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        staged.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n")
        os.replace(staged, target)
    except OSError as exc:
        LOG.warning("noise governor could not flush telemetry %s: %s", target, exc)
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    return True


@dataclass
class _PrefixMetrics:
    host: str
    path_prefix: str
    requests: int = 0
    status_429: int = 0
    status_503: int = 0
    waf_blocks: int = 0
    backoff_count: int = 0
    total_latency_ms: float = 0.0
    latency_samples: int = 0
    last_seen: float = 0.0


class NoiseController:
    """Per-(project, host:port) passive backoff, and token-bucket pacing with
    concurrency caps for projects that opted in. Every wait shares one
    ``max_wait`` budget per request."""

    def __init__(self, *, clock=time.monotonic, wall_clock=time.time, sleeper=asyncio.sleep,
                 max_wait=MAX_WAIT_SECONDS, max_telemetry_prefixes=MAX_TELEMETRY_PREFIXES):
        self.clock = clock
        self.wall_clock = wall_clock
        self.sleeper = sleeper
        self.max_wait = max_wait
        self.max_telemetry_prefixes = max_telemetry_prefixes
        self._hosts = {}
        self._globals = {}
        self._telemetry = {}
        self._telemetry_updated = {}

    def _state(self, project, host):
        state = self._hosts.get((project, host))
        if state is None:
            state = self._hosts[(project, host)] = _HostState(last_refill=self.clock())
        return state

    async def acquire(self, project, host, profile):
        """Wait out backoff and pacing within the budget. Returns the
        semaphores to release after the response (empty when unpaced)."""
        if profile is None and (project, host) not in self._hosts:
            return []  # Full speed and never backed off: keep no state.
        state = self._state(project, host)
        deadline = self.clock() + self.max_wait
        held = []
        # The host limiter is already referenced while a task waits on the
        # global quota. It must not be replaced by a second, independent one.
        state.acquiring += 1
        try:
            if profile is not None:
                for sem in (self._global_sem(project, profile), self._host_sem(state, profile)):
                    remaining = deadline - self.clock()
                    if remaining <= 0:
                        break
                    try:
                        await asyncio.wait_for(sem.acquire(), remaining)
                    except TimeoutError:
                        break
                    held.append(sem)
            while True:
                now = self.clock()
                remaining = deadline - now
                if remaining <= 0:
                    break
                wait = state.not_before - now
                if wait <= 0 and profile is not None:
                    wait = self._take_token(state, profile, now)
                if wait <= 0:
                    break
                await self.sleeper(min(wait, remaining))
        except BaseException:
            for sem in held:
                sem.release()
            raise
        finally:
            state.acquiring -= 1
        return held

    def forget_idle(self):
        """Drop host state that no longer holds anything back, so a long-lived
        gateway does not keep one entry per host ever contacted."""
        now = self.clock()
        idle = []
        for key, state in self._hosts.items():
            if state.acquiring:
                continue
            for name, sem in list(state.semaphores.items()):
                profile = PROFILES.get(name)
                if profile is None or (
                    sem._value == profile.max_per_host and not _has_active_waiters(sem)
                ):
                    del state.semaphores[name]
            if (
                state.streak == 0
                and state.not_before <= now
                and state.full_at <= now
                and not state.semaphores
            ):
                idle.append(key)
        for key in idle:
            del self._hosts[key]
        return len(idle)

    def _global_sem(self, project, profile):
        key = (project, profile.name)
        if key not in self._globals:
            self._globals[key] = asyncio.Semaphore(profile.max_global)
        return self._globals[key]

    @staticmethod
    def _host_sem(state, profile):
        if profile.name not in state.semaphores:
            state.semaphores[profile.name] = asyncio.Semaphore(profile.max_per_host)
        return state.semaphores[profile.name]

    @staticmethod
    def _take_token(state, profile, now):
        """Consume a token and return 0, or return the seconds until one is due."""
        if state.tokens is None:
            state.tokens, state.last_refill = float(profile.burst), now
        state.tokens = min(float(profile.burst),
                           state.tokens + max(0.0, now - state.last_refill) * profile.rps)
        state.last_refill = now
        if state.tokens >= 1.0:
            state.tokens -= 1.0
            state.full_at = now + (float(profile.burst) - state.tokens) / profile.rps
            return 0.0
        state.full_at = now + (float(profile.burst) - state.tokens) / profile.rps
        return (1.0 - state.tokens) / profile.rps

    def _record_telemetry(self, project, host, prefix, status_code, headers, *,
                          backed_off, latency_ms):
        bucket = self._telemetry.setdefault(project, {})
        key = f"{host}{prefix}"
        metrics = bucket.get(key)
        now_wall = float(self.wall_clock())
        if metrics is None:
            if len(bucket) >= self.max_telemetry_prefixes and bucket:
                oldest = min(bucket, key=lambda item: bucket[item].last_seen)
                del bucket[oldest]
            metrics = bucket[key] = _PrefixMetrics(host=host, path_prefix=prefix)
        metrics.requests += 1
        if status_code == 429:
            metrics.status_429 += 1
        elif status_code == 503:
            metrics.status_503 += 1
        if is_waf_block(headers):
            metrics.waf_blocks += 1
        if backed_off:
            metrics.backoff_count += 1
        if latency_ms is not None and latency_ms >= 0 and latency_ms == latency_ms:
            metrics.total_latency_ms += float(latency_ms)
            metrics.latency_samples += 1
        metrics.last_seen = now_wall
        self._telemetry_updated[project] = now_wall

    def telemetry_snapshot(self):
        """JSON-serializable per-project, per-(host, path_prefix) metrics."""
        snapshot = {}
        for project, prefixes in sorted(self._telemetry.items()):
            entries = {}
            for key, metrics in sorted(prefixes.items()):
                avg_latency = (
                    round(metrics.total_latency_ms / metrics.latency_samples, 2)
                    if metrics.latency_samples
                    else 0.0
                )
                block_rate = (
                    round(metrics.backoff_count / metrics.requests, 4)
                    if metrics.requests
                    else 0.0
                )
                entries[key] = {
                    "host": metrics.host,
                    "path_prefix": metrics.path_prefix,
                    "requests": metrics.requests,
                    "status_429": metrics.status_429,
                    "status_503": metrics.status_503,
                    "waf_blocks": metrics.waf_blocks,
                    "backoff_count": metrics.backoff_count,
                    "avg_latency_ms": avg_latency,
                    "block_rate": block_rate,
                }
            snapshot[project] = {
                "prefixes": entries,
                "updated_at": float(self._telemetry_updated.get(project, self.wall_clock())),
            }
        return snapshot

    def observe(self, project, host, status_code, headers, *, path="/", latency_ms=None):
        """Record a response. Returns the backoff applied (0 when none)."""
        triggered = backoff_signal(status_code, headers)
        self._record_telemetry(
            project,
            host,
            path_prefix(path),
            status_code,
            headers,
            backed_off=triggered,
            latency_ms=latency_ms,
        )
        if not triggered:
            if state := self._hosts.get((project, host)):
                state.streak = 0
            return 0.0
        state = self._state(project, host)
        retry_after = next(
            (value for name, value in headers.items() if str(name).lower() == "retry-after"),
            None,
        )
        delay = parse_retry_after(retry_after, now_wall=self.wall_clock(), max_backoff=self.max_wait)
        if delay is None:
            delay = min(self.max_wait, BASE_BACKOFF_SECONDS * (2 ** state.streak))
        state.streak = min(state.streak + 1, 10)
        state.not_before = max(state.not_before, self.clock() + delay)
        return delay


def parse_noise_file(path):
    """Return ``{project_id: profile}`` from the server's ``_noise.json``."""
    data = json.loads(Path(path).read_text())
    profiles = data.get("project_pacing") if isinstance(data, dict) else None
    if not isinstance(profiles, dict) or not all(
        isinstance(project, str) and isinstance(name, str) for project, name in profiles.items()
    ):
        raise ValueError("_noise.json must map project_pacing project ids to profile names")
    return {project: name for project, name in profiles.items() if name in PROFILES}


class NoiseGovernorAddon:
    def __init__(self, controller=None):
        self.controller = controller or NoiseController()
        self.control = control_file.View()
        self.pacing = {}
        self.pacing_stamp = None
        self.watcher = None
        self._traffic_dir = None
        self._telemetry_dirty = False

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
        if self._telemetry_dirty:
            self.flush_telemetry()

    async def _watch(self):
        while True:
            await asyncio.sleep(RELOAD_SECONDS)
            self.reload()
            self.controller.forget_idle()
            if self._telemetry_dirty:
                root = (
                    (ctx.options.traffic_dir if ctx is not None else None)
                    or self._traffic_dir
                )
                if root:
                    target = Path(root) / TELEMETRY_FILE
                    payload = self.controller.telemetry_snapshot()
                    self._telemetry_dirty = False
                    ok = await asyncio.to_thread(_write_telemetry_atomic, target, payload)
                    if not ok:
                        self._telemetry_dirty = True

    def flush_telemetry(self, traffic_dir=None):
        """Atomically write ``<traffic_dir>/_noise_telemetry.json``."""
        root = (
            traffic_dir
            or (ctx.options.traffic_dir if ctx is not None else None)
            or self._traffic_dir
        )
        if not root:
            return False
        target = Path(root) / TELEMETRY_FILE
        payload = self.controller.telemetry_snapshot()
        ok = _write_telemetry_atomic(target, payload)
        if ok:
            self._telemetry_dirty = False
        return ok

    def reload(self, traffic_dir=None):
        root = traffic_dir or (ctx.options.traffic_dir if ctx is not None else None)
        if not root:
            return
        self._traffic_dir = Path(root)
        try:
            self.control.refresh(Path(root) / "_control.json")
        except (OSError, ValueError) as exc:
            LOG.warning("noise governor kept its previous control view: %s", exc)
        path = Path(root) / NOISE_FILE
        current = control_file.stamp(path)
        if current == self.pacing_stamp:
            return
        try:
            pacing = {} if current is None else parse_noise_file(path)
        except (OSError, ValueError) as exc:
            LOG.warning("noise governor kept its previous pacing settings: %s", exc)
            return  # Retry on the next tick; the old settings stay in force.
        self.pacing, self.pacing_stamp = pacing, current

    def _route(self, flow):
        peer = flow.client_conn.peername
        project = self.control.ip_to_project.get(peer[0] if peer else "", UNATTRIBUTED)
        req = flow.request
        return project, host_key(req.host, req.port, req.scheme)

    async def requestheaders(self, flow):
        if flow.response is not None:
            return  # Answered by the gateway itself (identity refusal): nothing goes out.
        project, host = self._route(flow)
        profile = PROFILES.get(self.pacing.get(project))  # None: full speed
        held = await self.controller.acquire(project, host, profile)
        flow.metadata["noise_route"] = (project, host)
        flow.metadata["noise_path"] = getattr(flow.request, "path", "/") or "/"
        flow.metadata["noise_started_at"] = self.controller.clock()
        if held:
            flow.metadata["noise_sems"] = held

    def _release(self, flow):
        for sem in flow.metadata.pop("noise_sems", ()):
            sem.release()

    def response(self, flow):
        self._release(flow)
        route = flow.metadata.get("noise_route")
        if route is None or flow.response is None:
            return
        started = flow.metadata.pop("noise_started_at", None)
        latency_ms = (
            max(0.0, (self.controller.clock() - started) * 1000.0)
            if started is not None
            else None
        )
        self.controller.observe(
            *route,
            flow.response.status_code,
            flow.response.headers,
            path=flow.metadata.get("noise_path", "/"),
            latency_ms=latency_ms,
        )
        self._telemetry_dirty = True

    def error(self, flow):
        self._release(flow)
        flow.metadata.pop("noise_started_at", None)


addons = [NoiseGovernorAddon()]
