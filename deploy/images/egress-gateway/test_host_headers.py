"""Configured request headers: host matching, replacement, reload and a real proxy pass."""

import json
import sqlite3
import time
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import host_headers
import pytest
from mitmproxy.test import tflow
from test_proxy_integration import BODY, HEADERS, assert_echo, launch_mitmdump, post
from test_proxy_integration import certificates as certificates
from test_proxy_integration import origins as origins

HEADER = b"x-bug-bounty"


def use(monkeypatch, tmp_path, **options):
    """A HostHeaders reading <tmp_path>/_request_headers.json unless overridden."""
    values = {"request_headers_file": "", "traffic_dir": str(tmp_path), **options}
    monkeypatch.setattr(
        host_headers, "ctx", SimpleNamespace(options=SimpleNamespace(**values)),
    )
    return host_headers.HostHeaders()


def write(tmp_path, rules):
    (tmp_path / "_request_headers.json").write_text(json.dumps({"hosts": rules}))


def sent(addon, host, sni=None):
    """(name, value) X- fields the target would receive; tflow adds others."""
    flow = tflow.tflow()
    flow.client_conn.sni = sni  # tflow defaults SNI to "address".
    flow.request.headers["Host"] = host
    addon.requestheaders(flow)
    return [field for field in flow.request.headers.fields if field[0].lower().startswith(b"x-")]


def test_headers_follow_the_target_name(monkeypatch, tmp_path):
    write(tmp_path, {
        "*.example.test": {"X-Bug-Bounty": "researcher"},
        "example.org": {"X-Program": "one"},
        "localhost": {"X-Program": "local"},
    })
    addon = use(monkeypatch, tmp_path)
    expected = [(b"X-Bug-Bounty", b"researcher")]

    assert sent(addon, "www.example.test") == expected
    assert sent(addon, "a.b.example.test") == expected
    assert sent(addon, "WWW.EXAMPLE.TEST.:8443") == expected
    assert sent(addon, "example.test") == []  # *. covers subdomains only
    assert sent(addon, "notexample.test") == []
    assert sent(addon, "example.org") == [(b"X-Program", b"one")]
    assert sent(addon, "localhost") == [(b"X-Program", b"local")]
    # SNI names the target even when the guard CONNECTs to a resolved IP.
    assert sent(addon, "198.18.0.7", sni="api.example.test") == expected
    assert sent(addon, "api.example.test", sni="unrelated.test") == []


def test_configured_header_replaces_its_own_and_leaves_the_rest(monkeypatch, tmp_path):
    write(tmp_path, {"*.example.test": {"X-Bug-Bounty": "researcher"}})
    addon = use(monkeypatch, tmp_path)
    flow = tflow.tflow(resp=True)
    flow.client_conn.sni = None
    flow.request.headers["Host"] = "www.example.test"
    flow.request.headers["X-Bug-Bounty"] = "agent-guess"
    flow.request.headers.fields += ((b"x-bug-bounty", b"second"),)
    before = deepcopy(flow.request.get_state())
    response_before = deepcopy(flow.response.get_state())

    def others(state):
        return [field for field in state["headers"] if field[0].lower() != HEADER]

    addon.requestheaders(flow)

    assert others(flow.request.get_state()) == others(before)
    assert [field for field in flow.request.headers.fields if field[0].lower() == HEADER] == [
        (b"X-Bug-Bounty", b"researcher"),
    ]
    assert flow.response.get_state() == response_before
    state = deepcopy(flow.request.get_state())
    addon.requestheaders(flow)
    assert flow.request.get_state() == state


def test_rules_follow_the_file_and_its_removal(monkeypatch, tmp_path):
    path = tmp_path / "_request_headers.json"
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"hosts": {"*.example.test": {"X-Bug-Bounty": "elsewhere"}}}))
    addon = use(monkeypatch, tmp_path, request_headers_file=str(other))
    assert sent(addon, "www.example.test") == [(b"X-Bug-Bounty", b"elsewhere")]

    values = SimpleNamespace(request_headers_file="", traffic_dir=str(tmp_path))
    monkeypatch.setattr(host_headers, "ctx", SimpleNamespace(options=values))
    assert sent(addon, "www.example.test") == []
    one = [(b"X-Bug-Bounty", b"one")]
    write(tmp_path, {"*.example.test": {"X-Bug-Bounty": "one"}})
    assert sent(addon, "www.example.test") == one
    path.write_text("not json")  # keeps the last valid rules
    assert sent(addon, "www.example.test") == one
    renamed = [(b"X-Bug-Bounty", b"renamed-researcher")]
    write(tmp_path, {"*.example.test": {"X-Bug-Bounty": "renamed-researcher"}})
    assert sent(addon, "www.example.test") == renamed
    path.unlink()
    assert sent(addon, "www.example.test") == []


@pytest.mark.parametrize("rules", [
    [],
    {"*.com": {"X-Bug-Bounty": "researcher"}},
    {"a.*.example.test": {"X-Bug-Bounty": "researcher"}},
    {"*.Example.Test": {"X-Bug-Bounty": "researcher"}},
    {"*.example.test": {}},
    {"*.example.test": {"Bad Name": "researcher"}},
    {"*.example.test": {"X-Bug-Bounty": "two\r\nlines"}},
    {"*.example.test": {"X-Bug-Bounty": 7}},
])
def test_invalid_rules_are_rejected(tmp_path, rules):
    path = tmp_path / "headers.json"
    path.write_text(json.dumps({"hosts": rules}))
    with pytest.raises(ValueError):
        host_headers.parse(path)


def test_proxy_forwards_the_header_and_records_it(tmp_path, certificates, origins):
    directory = tmp_path / "proxy"
    directory.mkdir()
    rules = directory / "rules.json"
    rules.write_text(json.dumps({"hosts": {"127.0.0.1": {"X-Bug-Bounty": "researcher"}}}))
    (directory / "_control.json").write_text(json.dumps({
        "ip_to_project": {"127.0.0.1": "proj_example"},
    }))
    http_url = origins["http"].url
    https_url = origins["https"].url.replace("127.0.0.1", "localhost")

    def received(origin):
        headers = origin.requests[-1][2]
        return [value for name, value in headers if name.lower() == "x-bug-bounty"]

    with launch_mitmdump(
        directory, directory / "conf",
        "--scripts", str(Path(__file__).with_name("host_headers.py")),
        "--set", f"request_headers_file={rules}",
        "--scripts", str(Path(__file__).with_name("traffic_recorder.py")),
        "--set", f"traffic_dir={directory}",
        "--set", f"ssl_verify_upstream_trusted_ca={certificates.ca}",
        "--set", "anticache=false", "--set", "anticomp=false",
    ) as proxy:
        # Plain HTTP is named by its Host header.
        assert_echo(post(proxy, http_url + "/echo", HEADERS, BODY))
        assert received(origins["http"]) == ["researcher"]
        # HTTPS is named by its SNI, here "localhost", which has no rule yet.
        assert_echo(post(proxy, https_url + "/echo", HEADERS, BODY))
        assert received(origins["https"]) == []
        rules.write_text(json.dumps({"hosts": {
            "127.0.0.1": {"X-Bug-Bounty": "researcher"},
            "localhost": {"X-Bug-Bounty": "researcher"},
        }}))
        assert_echo(post(proxy, https_url + "/echo", HEADERS, BODY))
        assert received(origins["https"]) == ["researcher"]
        heads = []
        for _ in range(200):
            with sqlite3.connect(directory / "proj_example" / "index.sqlite") as connection:
                heads = [row[0] for row in connection.execute("SELECT req_head FROM exchange_bodies")]
            if len(heads) == 3:
                break
            time.sleep(0.05)
    assert len(heads) == 3
    assert sum("X-Bug-Bounty: researcher\n" in head for head in heads) == 2


def _make_project_flow(peer_ip: str, host: str, ua: str = "Mozilla/5.0", method: str = "GET", sni=None):
    flow = tflow.tflow()
    flow.client_conn.peername = (peer_ip, 50000)
    flow.client_conn.sni = sni
    flow.request.method = method
    flow.request.headers["Host"] = host
    if ua is not None:
        flow.request.headers["User-Agent"] = ua
    else:
        flow.request.headers.pop("User-Agent", None)
    return flow


def test_project_headers_append_replace_isolate_and_skip_cors_preflight(monkeypatch, tmp_path):
    (tmp_path / "_control.json").write_text(json.dumps({
        "ip_to_project": {
            "172.30.247.10": "proj_a",
            "172.30.247.11": "proj_b",
        },
        "ignore_hosts": [],
    }))
    (tmp_path / "_project_headers.json").write_text(json.dumps({
        "projects": {
            "proj_a": {
                "ua_mode": "append",
                "user_agent": "researcher-handle",
                "headers": {"X-Bug-Bounty": "researcher"},
                "hosts": ["api.example.test", "*.example.test"],
            },
            "proj_b": {
                "ua_mode": "replace",
                "user_agent": "CustomScanner/1.0",
                "headers": {"X-Program": "beta"},
                "hosts": [],
            },
        }
    }))
    addon = use(monkeypatch, tmp_path)

    # proj_a matching host: UA appended, custom header added.
    flow_a = _make_project_flow("172.30.247.10", "api.example.test", ua="Chrome/120 CyberAgent")
    addon.requestheaders(flow_a)
    assert flow_a.request.headers["User-Agent"] == "Chrome/120 CyberAgent researcher-handle"
    assert flow_a.request.headers["X-Bug-Bounty"] == "researcher"
    # Running again does not duplicate the appended UA marker.
    addon.requestheaders(flow_a)
    assert flow_a.request.headers["User-Agent"] == "Chrome/120 CyberAgent researcher-handle"

    # proj_a non-matching third-party host: untouched.
    flow_third = _make_project_flow("172.30.247.10", "cdn.thirdparty.test", ua="Chrome/120")
    addon.requestheaders(flow_third)
    assert flow_third.request.headers["User-Agent"] == "Chrome/120"
    assert "X-Bug-Bounty" not in flow_third.request.headers

    # proj_a CORS preflight: UA applied, custom X- header skipped so preflight is not broken.
    flow_opt = _make_project_flow("172.30.247.10", "api.example.test", ua="Chrome/120", method="OPTIONS")
    flow_opt.request.headers["Access-Control-Request-Method"] = "POST"
    addon.requestheaders(flow_opt)
    assert flow_opt.request.headers["User-Agent"] == "Chrome/120 researcher-handle"
    assert "X-Bug-Bounty" not in flow_opt.request.headers

    # proj_b empty hosts applies everywhere and replaces UA completely.
    flow_b = _make_project_flow("172.30.247.11", "any.target.test", ua="Chrome/120 CyberAgent")
    addon.requestheaders(flow_b)
    assert flow_b.request.headers["User-Agent"] == "CustomScanner/1.0"
    assert flow_b.request.headers["X-Program"] == "beta"
    assert "X-Bug-Bounty" not in flow_b.request.headers

    # Unknown worker IP receives neither project's rules.
    flow_u = _make_project_flow("172.30.247.99", "api.example.test", ua="Chrome/120")
    addon.requestheaders(flow_u)
    assert flow_u.request.headers["User-Agent"] == "Chrome/120"
    assert "X-Bug-Bounty" not in flow_u.request.headers


def test_project_headers_override_global_and_survive_corrupt_reload(monkeypatch, tmp_path):
    (tmp_path / "_control.json").write_text(json.dumps({
        "ip_to_project": {"172.30.247.10": "proj_a"},
        "ignore_hosts": [],
    }))
    write(tmp_path, {"*.example.test": {"X-Bug-Bounty": "global"}})
    proj_file = tmp_path / "_project_headers.json"
    proj_file.write_text(json.dumps({
        "projects": {
            "proj_a": {
                "ua_mode": "default",
                "user_agent": None,
                "headers": {"X-Bug-Bounty": "project-override"},
                "hosts": ["*.example.test"],
            }
        }
    }))
    addon = use(monkeypatch, tmp_path)
    flow = _make_project_flow("172.30.247.10", "api.example.test")
    addon.requestheaders(flow)
    assert flow.request.headers["X-Bug-Bounty"] == "project-override"

    # Corrupt project file keeps last valid project rules.
    proj_file.write_text("{bad json")
    flow2 = _make_project_flow("172.30.247.10", "api.example.test")
    addon.requestheaders(flow2)
    assert flow2.request.headers["X-Bug-Bounty"] == "project-override"

    # Removing project file falls back to global rule cleanly.
    proj_file.unlink()
    flow3 = _make_project_flow("172.30.247.10", "api.example.test")
    addon.requestheaders(flow3)
    assert flow3.request.headers["X-Bug-Bounty"] == "global"


@pytest.mark.parametrize("bad_projects", [
    {"p1": {"ua_mode": "invalid", "user_agent": "x", "headers": {}, "hosts": []}},
    {"p1": {"ua_mode": "append", "user_agent": None, "headers": {}, "hosts": []}},
    {"p1": {"ua_mode": "default", "user_agent": "x", "headers": {}, "hosts": []}},
    {"p1": {"ua_mode": "default", "user_agent": None, "headers": {"Cookie": "a=b"}, "hosts": []}},
    {"p1": {"ua_mode": "default", "user_agent": None, "headers": {"User-Agent": "x"}, "hosts": []}},
    {"p1": {"ua_mode": "default", "user_agent": None, "headers": {"X-A": "1", "x-a": "2"}, "hosts": []}},
    {"p1": {"ua_mode": "default", "user_agent": None, "headers": {}, "hosts": ["*.com"]}},
])
def test_invalid_project_headers_file_rejected(tmp_path, bad_projects):
    path = tmp_path / "_project_headers.json"
    path.write_text(json.dumps({"projects": bad_projects}))
    with pytest.raises(ValueError):
        host_headers.parse_project_headers(path)
