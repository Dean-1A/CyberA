"""Noise Governor, exercised through the addon's own mitmproxy hooks."""

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

GATEWAY_DIR = Path(__file__).resolve().parent


def _load(name: str):
    if str(GATEWAY_DIR) not in sys.path:
        sys.path.insert(0, str(GATEWAY_DIR))
    spec = importlib.util.spec_from_file_location(name, GATEWAY_DIR / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ng = _load("noise_governor")
cf = _load("control_file")


class Clock:
    def __init__(self):
        self.now = 100.0
        self.sleeps = []

    def __call__(self):
        return self.now

    async def sleep(self, delay):
        self.sleeps.append(round(delay, 3))
        self.now += delay


def make_addon(tmp_path, *, ip_to_project=None, pacing=None, max_wait=ng.MAX_WAIT_SECONDS):
    clock = Clock()
    controller = ng.NoiseController(
        clock=clock, wall_clock=lambda: 1_700_000_000.0, sleeper=clock.sleep, max_wait=max_wait
    )
    addon = ng.NoiseGovernorAddon(controller)
    (tmp_path / "_control.json").write_text(
        json.dumps({"ip_to_project": ip_to_project or {"10.0.0.2": "p1", "10.0.0.3": "p2"}})
    )
    if pacing is not None:
        (tmp_path / "_noise.json").write_text(json.dumps({"project_pacing": pacing}))
    addon.reload(tmp_path)
    return addon, clock


def flow(host="app.test", *, ip="10.0.0.2", port=443, scheme="https"):
    return SimpleNamespace(
        client_conn=SimpleNamespace(peername=(ip, 50000)),
        request=SimpleNamespace(host=host, port=port, scheme=scheme),
        response=None,
        metadata={},
    )


def answer(addon, f, status=200, headers=None):
    f.response = SimpleNamespace(status_code=status, headers=headers or {})
    addon.response(f)


def send(addon, f, status=200, headers=None):
    asyncio.run(addon.requestheaders(f))
    answer(addon, f, status, headers)


def test_normal_requests_run_at_full_speed(tmp_path):
    addon, clock = make_addon(tmp_path)
    for n in range(50):
        send(addon, flow(f"h{n % 3}.app.test"), status=200 if n % 2 else 403)
    assert clock.sleeps == []


def test_429_backs_off_only_that_host_and_recovers(tmp_path):
    addon, clock = make_addon(tmp_path)
    send(addon, flow(), status=429, headers={"Retry-After": "5"})
    send(addon, flow("other.app.test"))
    send(addon, flow(port=8443))  # another port is another bucket
    send(addon, flow(ip="10.0.0.3"))  # another project is another bucket
    assert clock.sleeps == []

    send(addon, flow())  # waits out the 5 s, gets a normal answer
    assert clock.sleeps == [5.0]
    send(addon, flow())
    send(addon, flow())
    assert clock.sleeps == [5.0]  # full speed again


def test_backoff_without_retry_after_grows_and_resets(tmp_path):
    addon, clock = make_addon(tmp_path)
    send(addon, flow(), status=429)
    send(addon, flow(), status=429)
    send(addon, flow(), status=429)
    assert clock.sleeps == [2.0, 4.0]
    send(addon, flow())  # 8 s, then a normal answer resets the streak
    send(addon, flow(), status=429)
    send(addon, flow())
    assert clock.sleeps == [2.0, 4.0, 8.0, 2.0]


def test_every_wait_is_capped(tmp_path):
    addon, clock = make_addon(tmp_path)
    send(addon, flow(), status=429, headers={"retry-after": "3600"})
    send(addon, flow())
    assert clock.sleeps == [30.0]


def test_only_explicit_slow_down_signals_trigger_backoff(tmp_path):
    addon, clock = make_addon(tmp_path)
    for status, headers in [
        (503, {}),  # a broken app, not a rate limit
        (403, {"server": "cloudflare"}),
        (500, {}),
    ]:
        send(addon, flow(), status=status, headers=headers)
    assert clock.sleeps == []
    for headers in ({"cf-mitigated": "challenge"}, {"X-Amzn-Waf-Action": "block"}):
        send(addon, flow(), status=403, headers=headers)
    send(addon, flow(), status=503, headers={"Retry-After": "1"})
    send(addon, flow())
    assert clock.sleeps == [2.0, 4.0, 1.0]


def test_project_pacing_applies_only_to_projects_that_opted_in(tmp_path):
    addon, clock = make_addon(tmp_path, pacing={"p1": "quiet", "p2": "unknown"})
    for _ in range(4):  # quiet: burst 4
        send(addon, flow())
    assert clock.sleeps == []
    send(addon, flow())
    assert clock.sleeps == [0.5]  # 2 requests per second after the burst
    for _ in range(10):
        send(addon, flow(ip="10.0.0.3"))  # p2 has no valid profile
    assert clock.sleeps == [0.5]


def test_pacing_concurrency_cap_never_blocks_past_the_budget(tmp_path):
    clock_controller = ng.NoiseController(max_wait=0.05)
    addon = ng.NoiseGovernorAddon(clock_controller)
    (tmp_path / "_control.json").write_text(json.dumps({"ip_to_project": {"10.0.0.2": "p1"}}))
    (tmp_path / "_noise.json").write_text(json.dumps({"project_pacing": {"p1": "quiet"}}))
    addon.reload(tmp_path)

    async def run():
        first, second = flow(), flow()
        await addon.requestheaders(first)  # holds quiet's single per-host slot
        await addon.requestheaders(second)  # gives up waiting after the budget
        # The first holds the global and the per-host slot; the second gets
        # only the global one and goes out once its budget is spent.
        assert len(first.metadata["noise_sems"]) == 2
        assert len(second.metadata["noise_sems"]) == 1
        answer(addon, first)
        answer(addon, second)
        third = flow()
        await addon.requestheaders(third)
        assert len(third.metadata["noise_sems"]) == 2  # the slot was released

    asyncio.run(run())


def test_pacing_settings_reload_and_keep_last_valid(tmp_path):
    addon, _ = make_addon(tmp_path, pacing={"p1": "balanced"})
    assert addon.pacing == {"p1": "balanced"}
    noise = tmp_path / "_noise.json"
    noise.write_text("{broken")
    addon.reload(tmp_path)
    assert addon.pacing == {"p1": "balanced"}
    noise.write_text(json.dumps({"project_pacing": {"p2": "quiet"}}))
    addon.reload(tmp_path)
    assert addon.pacing == {"p2": "quiet"}
    noise.unlink()
    addon.reload(tmp_path)
    assert addon.pacing == {}


def test_host_key_canonicalizes_aliases():
    assert ng.host_key("App.Test.", 443, "https") == "app.test:443"
    assert ng.host_key("app.test", None, "https") == "app.test:443"
    assert ng.host_key("app.test", None, "http") == "app.test:80"
    assert ng.host_key("::ffff:127.0.0.1", 80) == "127.0.0.1:80"
    assert ng.host_key("[2001:DB8::1]", 8443) == "[2001:db8::1]:8443"
    assert ng.host_key("bücher.example", 443) == "xn--bcher-kva.example:443"


def test_parse_retry_after_delta_and_http_date():
    from datetime import UTC, datetime

    assert ng.parse_retry_after("12") == 12.0
    assert ng.parse_retry_after("999") == 30.0
    assert ng.parse_retry_after("0") == 0.5
    assert ng.parse_retry_after("garbage") is None
    now = datetime(2026, 11, 27, 12, 0, 0, tzinfo=UTC).timestamp()
    assert ng.parse_retry_after("Fri, 27 Nov 2026 12:00:20 GMT", now_wall=now) == 20.0


def test_invalid_control_file_keeps_the_previous_view(tmp_path):
    path = tmp_path / "_control.json"
    path.write_text(json.dumps({
        "ip_to_project": {"10.0.0.2": "p1"},
        "ignore_hosts": ["llm.example"],
    }))
    view = cf.View()
    assert view.refresh(path) == "loaded"
    path.write_text(json.dumps({
        "ip_to_project": {"10.0.0.9": "p9"},
        "ignore_hosts": "llm.example",  # invalid
    }))
    try:
        view.refresh(path)
    except ValueError:
        pass
    assert view.ip_to_project == {"10.0.0.2": "p1"}
    assert view.ignore_hosts == ["llm.example"]


def test_full_speed_traffic_keeps_no_state_and_idle_backoff_is_forgotten(tmp_path):
    addon, clock = make_addon(tmp_path)
    for n in range(100):
        send(addon, flow(f"h{n}.app.test"))
    assert addon.controller._hosts == {}
    send(addon, flow(), status=429, headers={"Retry-After": "1"})
    assert len(addon.controller._hosts) == 1
    assert addon.controller.forget_idle() == 0  # still backing off
    clock.now += 2
    send(addon, flow())  # a normal answer resets the streak
    assert addon.controller.forget_idle() == 1 and addon.controller._hosts == {}


def flow_with_path(host="app.test", path="/", *, ip="10.0.0.2", port=443, scheme="https"):
    return SimpleNamespace(
        client_conn=SimpleNamespace(peername=(ip, 50000)),
        request=SimpleNamespace(host=host, port=port, scheme=scheme, path=path),
        response=None,
        metadata={},
    )


def test_telemetry_tracks_per_project_prefix_metrics_and_latency(tmp_path):
    addon, clock = make_addon(tmp_path)

    async def timed_send(f, *, latency_s, status=200, headers=None):
        await addon.requestheaders(f)
        clock.now += latency_s
        answer(addon, f, status=status, headers=headers)

    async def run():
        await timed_send(flow_with_path("app.test", "/api/users/123?foo=bar"), latency_s=0.10, status=200)
        await timed_send(flow_with_path("app.test", "/api/users/456"), latency_s=0.30, status=429, headers={"Retry-After": "1"})
        await timed_send(flow_with_path("app.test", "/api/users/789"), latency_s=0.20, status=403, headers={"cf-mitigated": "challenge"})
        await timed_send(flow_with_path("app.test", "/health"), latency_s=0.05, status=503)
        await timed_send(flow_with_path("app.test", "/health"), latency_s=0.15, status=503, headers={"Retry-After": "1"})
        await timed_send(flow_with_path("other.test", "/v1/items", ip="10.0.0.3"), latency_s=0.04, status=200)

    asyncio.run(run())
    snap = addon.controller.telemetry_snapshot()

    assert set(snap) == {"p1", "p2"}
    assert isinstance(snap["p1"]["updated_at"], float)

    api_users = snap["p1"]["prefixes"]["app.test:443/api/users"]
    assert api_users["requests"] == 3
    assert api_users["status_429"] == 1
    assert api_users["status_503"] == 0
    assert api_users["waf_blocks"] == 1
    assert api_users["backoff_count"] == 2
    assert api_users["avg_latency_ms"] == 200.0
    assert api_users["block_rate"] == round(2 / 3, 4)

    health = snap["p1"]["prefixes"]["app.test:443/health"]
    assert health["requests"] == 2
    assert health["status_503"] == 2
    assert health["backoff_count"] == 1
    assert health["block_rate"] == 0.5
    assert health["avg_latency_ms"] == 100.0

    other = snap["p2"]["prefixes"]["other.test:443/v1/items"]
    assert other["requests"] == 1
    assert other["backoff_count"] == 0
    assert other["block_rate"] == 0.0
    assert other["avg_latency_ms"] == 40.0


def test_path_prefix_normalizes_dynamic_segments_and_query():
    assert ng.path_prefix("/") == "/"
    assert ng.path_prefix("") == "/"
    assert ng.path_prefix("/api/v1/orders/98765?expand=true") == "/api/v1"
    assert ng.path_prefix("/users/12345") == "/users/:id"
    assert ng.path_prefix("/items/550e8400-e29b-41d4-a716-446655440000") == "/items/:id"


def test_flush_telemetry_writes_atomically_without_tmp_leftovers(tmp_path):
    addon, _ = make_addon(tmp_path)
    send(addon, flow_with_path("app.test", "/login"), status=429)
    assert addon._telemetry_dirty is True

    assert addon.flush_telemetry() is True
    assert addon._telemetry_dirty is False
    telemetry_path = tmp_path / ng.TELEMETRY_FILE
    assert telemetry_path.is_file()
    assert not list(tmp_path.glob(".*.tmp"))

    loaded = json.loads(telemetry_path.read_text())
    assert loaded["p1"]["prefixes"]["app.test:443/login"]["status_429"] == 1
    assert loaded["p1"]["prefixes"]["app.test:443/login"]["block_rate"] == 1.0


def test_telemetry_prefix_cardinality_is_bounded():
    now = [1000.0]
    controller = ng.NoiseController(wall_clock=lambda: now[0], max_telemetry_prefixes=3)
    for i in range(5):
        now[0] += 1.0
        controller.observe("p1", "app.test:443", 200, {}, path=f"/p{i}")
    snap = controller.telemetry_snapshot()
    assert len(snap["p1"]["prefixes"]) == 3
    assert "app.test:443/p4" in snap["p1"]["prefixes"]
    assert "app.test:443/p0" not in snap["p1"]["prefixes"]


def test_cancelled_acquire_releases_all_semaphores_with_zero_leak():
    profile = ng.PROFILES["quiet"]  # max_per_host=1, max_global=8

    async def run():
        # Case 1: Cancelled while waiting on per-host semaphore after acquiring global semaphore
        controller = ng.NoiseController(max_wait=10.0)
        held1 = await controller.acquire("p1", "app.test:443", profile)
        global_sem = controller._globals[("p1", profile.name)]
        host_sem = controller._hosts[("p1", "app.test:443")].semaphores[profile.name]
        assert global_sem._value == profile.max_global - 1
        assert host_sem._value == 0

        waiter = asyncio.create_task(controller.acquire("p1", "app.test:443", profile))
        await asyncio.sleep(0)
        # waiter acquired global_sem and is blocked on host_sem
        assert global_sem._value == profile.max_global - 2
        waiter.cancel()
        try:
            await waiter
            raise AssertionError("expected CancelledError")
        except asyncio.CancelledError:
            pass
        # Global semaphore acquired by waiter must have been released cleanly!
        assert global_sem._value == profile.max_global - 1
        assert host_sem._value == 0
        for sem in held1:
            sem.release()
        assert global_sem._value == profile.max_global
        assert host_sem._value == profile.max_per_host

        # Case 2: Cancelled while sleeping in backoff after acquiring both semaphores
        sleep_started = asyncio.Event()

        async def blocking_sleep(_delay):
            sleep_started.set()
            await asyncio.sleep(60)

        controller2 = ng.NoiseController(sleeper=blocking_sleep, max_wait=10.0)
        controller2.observe("p1", "slow.test:443", 429, {"Retry-After": "5"})
        task2 = asyncio.create_task(controller2.acquire("p1", "slow.test:443", profile))
        await sleep_started.wait()
        g2 = controller2._globals[("p1", profile.name)]
        h2 = controller2._hosts[("p1", "slow.test:443")].semaphores[profile.name]
        assert g2._value == profile.max_global - 1
        assert h2._value == 0
        task2.cancel()
        try:
            await task2
            raise AssertionError("expected CancelledError")
        except asyncio.CancelledError:
            pass
        assert g2._value == profile.max_global
        assert h2._value == profile.max_per_host

    asyncio.run(run())


def test_global_queue_pins_host_limiter_until_waiter_settles():
    async def run():
        clock = Clock()
        controller = ng.NoiseController(clock=clock, sleeper=clock.sleep)
        profile = ng.PROFILES["quiet"]
        gate = controller._global_sem("p1", profile)
        for _ in range(profile.max_global):
            await gate.acquire()
        first = asyncio.create_task(controller.acquire("p1", "one", profile))
        second = asyncio.create_task(controller.acquire("p1", "one", profile))
        await asyncio.sleep(0)
        state = controller._hosts[("p1", "one")]
        limiter = state.semaphores[profile.name]
        assert controller.forget_idle() == 0
        first.cancel()
        await asyncio.gather(first, return_exceptions=True)
        assert first.cancelled()
        assert controller.forget_idle() == 0
        gate.release()
        held = await asyncio.wait_for(second, 1)
        assert held == [gate, limiter]
        assert state.semaphores[profile.name] is limiter
        assert controller.forget_idle() == 0
        for sem in held:
            sem.release()
        for _ in range(profile.max_global - 1):
            gate.release()
        clock.now += profile.burst / profile.rps
        assert controller.forget_idle() == 1

    asyncio.run(run())


def test_forget_idle_evicts_paced_hosts_when_unheld_and_refilled(tmp_path):
    addon, clock = make_addon(tmp_path, pacing={"p1": "quiet"})

    async def run():
        in_flight = flow("active.test")
        await addon.requestheaders(in_flight)
        # Active in-flight host cannot be evicted
        assert addon.controller.forget_idle() == 0
        assert ("p1", "active.test:443") in addon.controller._hosts
        answer(addon, in_flight)

        # Immediately after request, token bucket is not yet refilled (0.5s needed)
        assert addon.controller.forget_idle() == 0
        # Once idle long enough for tokens to refill, unheld semaphore & host state are evicted
        clock.now += 1.0
        assert addon.controller.forget_idle() == 1
        assert addon.controller._hosts == {}

    asyncio.run(run())


def test_done_cancels_watcher_and_flushes_dirty_telemetry(tmp_path):
    addon, _ = make_addon(tmp_path)
    send(addon, flow_with_path("app.test", "/api/ping"), status=200)
    assert addon._telemetry_dirty is True

    async def run():
        addon.watcher = asyncio.create_task(asyncio.sleep(60))
        addon.done()
        assert addon.watcher is None
        assert addon._telemetry_dirty is False
        await asyncio.sleep(0)

    asyncio.run(run())
    telemetry_path = tmp_path / ng.TELEMETRY_FILE
    assert telemetry_path.is_file()
    loaded = json.loads(telemetry_path.read_text())
    assert loaded["p1"]["prefixes"]["app.test:443/api/ping"]["requests"] == 1
