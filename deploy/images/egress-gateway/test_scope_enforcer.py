"""Gateway ScopeEnforcerAddon and PolicyEvaluator unit tests."""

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


se = _load("scope_enforcer")
ng = _load("noise_governor")


def make_flow(
    host="app.target.example",
    path="/",
    *,
    method="GET",
    ip="10.0.0.2",
    sni=None,
    port=443,
    scheme="https",
):
    return SimpleNamespace(
        client_conn=SimpleNamespace(peername=(ip, 51234), sni=sni),
        request=SimpleNamespace(
            host=host,
            pretty_host=host,
            port=port,
            scheme=scheme,
            method=method,
            path=path,
        ),
        response=None,
        metadata={},
    )


def write_files(tmp_path, *, control=None, policy=None):
    if control is not None:
        (tmp_path / "_control.json").write_text(json.dumps(control))
    if policy is not None:
        (tmp_path / se.SCOPE_POLICY_FILE).write_text(json.dumps(policy))


def make_addon(tmp_path, *, control=None, policy=None):
    write_files(
        tmp_path,
        control=control
        or {
            "ip_to_project": {"10.0.0.2": "proj_1", "10.0.0.3": "proj_2"},
            "ignore_hosts": ["llm.internal.local", "*.openai.example"],
        },
        policy=policy,
    )
    addon = se.ScopeEnforcerAddon()
    addon.reload(tmp_path)
    return addon


def test_out_of_scope_is_100_percent_blocked_at_requestheaders_and_connect(tmp_path):
    policy = {
        "schema_version": 1,
        "intercept_rules": {"allow": {}, "block": {}},
        "projects": {
            "proj_1": {
                "policy_version": 3,
                "enforce_scope": True,
                "in_scope_domains": ["target.example"],
                "in_scope_cidrs": ["192.0.2.0/24"],
                "out_of_scope_domains": ["billing.target.example"],
                "out_of_scope_cidrs": ["192.0.2.250/32"],
            }
        },
    }
    addon = make_addon(tmp_path, policy=policy)

    # In-scope exact domain, subdomain, and CIDR allowed
    for host in ("target.example", "api.target.example", "192.0.2.15", "::ffff:192.0.2.15"):
        f = make_flow(host, "/status")
        addon.requestheaders(f)
        assert f.response is None, f"{host} should be allowed"

    # Out-of-scope domain, explicit excluded subdomain, excluded IP, and foreign IP blocked
    for host in (
        "evil.other.example",
        "billing.target.example",
        "sub.billing.target.example",
        "192.0.2.250",
        "198.51.100.9",
    ):
        f_req = make_flow(host, "/index")
        addon.requestheaders(f_req)
        assert f_req.response is not None
        assert f_req.response.status_code == 403
        body = json.loads(f_req.response.content)
        assert body["error"] == "out_of_scope"
        assert body["policy_version"] == 3

        f_conn = make_flow(host, method="CONNECT")
        addon.http_connect(f_conn)
        assert f_conn.response is not None
        assert f_conn.response.status_code == 403
        assert json.loads(f_conn.response.content)["error"] == "out_of_scope"

    assert addon.blocked_count("proj_1", "out_of_scope") == 10
    assert addon.blocked_count("proj_1") == 10


def test_enforce_scope_with_empty_in_scope_blocks_everything(tmp_path):
    policy = {
        "projects": {
            "proj_1": {
                "policy_version": 1,
                "enforce_scope": True,
                "in_scope_domains": [],
                "in_scope_cidrs": [],
            }
        }
    }
    addon = make_addon(tmp_path, policy=policy)
    f = make_flow("anything.example", "/")
    addon.requestheaders(f)
    assert f.response is not None
    assert f.response.status_code == 403
    assert json.loads(f.response.content)["error"] == "out_of_scope"


def test_global_intercept_allow_overrides_block_for_domain_and_cidr(tmp_path):
    policy = {
        "intercept_rules": {
            "block": {
                "domain_suffix": ["corp.internal"],
                "cidr": ["10.0.0.0/8"],
            },
            "allow": {
                "domain_suffix": ["sandbox.corp.internal"],
                "cidr": ["10.20.30.0/24"],
            },
        },
        "projects": {
            "proj_1": {
                "policy_version": 2,
                "enforce_scope": False,
            }
        },
    }
    addon = make_addon(tmp_path, policy=policy)

    # Blocked domain & CIDR
    for host in ("hr.corp.internal", "corp.internal", "10.1.2.3"):
        f = make_flow(host, "/")
        addon.requestheaders(f)
        assert f.response is not None
        assert f.response.status_code == 403
        assert json.loads(f.response.content)["error"] == "intercept_blocked"

    # Allow overrides block for both domain suffix and CIDR
    for host in ("sandbox.corp.internal", "app.sandbox.corp.internal", "10.20.30.40"):
        f = make_flow(host, "/")
        addon.requestheaders(f)
        assert f.response is None, f"{host} should be allowed by allow override"

    assert addon.blocked_count("proj_1", "intercept_blocked") == 3


def test_forbidden_paths_blocks_prefixes_and_regexes(tmp_path):
    policy = {
        "projects": {
            "proj_1": {
                "policy_version": 4,
                "enforce_scope": True,
                "in_scope_domains": ["app.target.example"],
                "forbidden_paths": [
                    "/admin/destroy",
                    r"^/internal/debug/[0-9]+$",
                    "re:/backup/.*\\.sql$",
                ],
            }
        }
    }
    addon = make_addon(tmp_path, policy=policy)

    blocked_paths = [
        "/admin/destroy",
        "/admin/destroy/all?force=1",
        "/internal/debug/42",
        "/backup/db_dump.sql",
    ]
    for path in blocked_paths:
        f = make_flow("app.target.example", path)
        addon.requestheaders(f)
        assert f.response is not None, f"{path} should be blocked"
        assert f.response.status_code == 403
        body = json.loads(f.response.content)
        assert body["error"] == "forbidden_path"
        assert body["policy_version"] == 4

    allowed_paths = [
        "/admin/destroyer",  # boundary-safe prefix match
        "/admin/dashboard",
        "/internal/debug/info",
        "/backup/readme.txt",
    ]
    for path in allowed_paths:
        f = make_flow("app.target.example", path)
        addon.requestheaders(f)
        assert f.response is None, f"{path} should be allowed"

    assert addon.blocked_count("proj_1", "forbidden_path") == len(blocked_paths)


def test_write_protection_blocks_mutating_methods_and_allows_safe_reads(tmp_path):
    policy = {
        "projects": {
            "proj_1": {
                "policy_version": 5,
                "enforce_scope": True,
                "in_scope_domains": ["app.target.example"],
                "write_protection_enabled": True,
                "write_protection_paths": ["/logout", "/password", "/delete-account"],
            }
        }
    }
    addon = make_addon(tmp_path, policy=policy)

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        for path in ("/logout", "/api/v1/logout", "/account/password", "/users/1/delete-account"):
            f = make_flow("app.target.example", path, method=method)
            addon.requestheaders(f)
            assert f.response is not None, f"{method} {path} should be blocked"
            assert f.response.status_code == 403
            body = json.loads(f.response.content)
            assert body["error"] == "write_protection"
            assert body["policy_version"] == 5

    # Safe methods on protected paths remain allowed
    for method in ("GET", "HEAD", "OPTIONS"):
        for path in ("/logout", "/password", "/delete-account"):
            f = make_flow("app.target.example", path, method=method)
            addon.requestheaders(f)
            assert f.response is None, f"{method} {path} should be allowed"

    # Mutating methods on unrelated paths remain allowed
    for path in ("/api/profile", "/logout-info", "/search"):
        f = make_flow("app.target.example", path, method="POST")
        addon.requestheaders(f)
        assert f.response is None, f"POST {path} should be allowed"


def test_ignore_hosts_bypass_enforcement(tmp_path):
    policy = {
        "intercept_rules": {
            "block": {"domain_suffix": ["internal.local", "openai.example"]},
        },
        "projects": {
            "proj_1": {
                "policy_version": 1,
                "enforce_scope": True,
                "in_scope_domains": ["target.example"],
            }
        },
    }
    addon = make_addon(tmp_path, policy=policy)

    for host in ("llm.internal.local", "api.openai.example"):
        f = make_flow(host, "/v1/chat/completions", method="POST")
        addon.requestheaders(f)
        assert f.response is None

        fc = make_flow(host, method="CONNECT")
        addon.http_connect(fc)
        assert fc.response is None

    assert addon.blocked_count() == 0


def test_hot_reload_updates_policy_and_keeps_last_valid_on_corrupt_json(tmp_path):
    now = [100.0]
    policy_v1 = {
        "projects": {
            "proj_1": {
                "policy_version": 1,
                "enforce_scope": True,
                "in_scope_domains": ["alpha.example"],
            }
        }
    }
    write_files(
        tmp_path,
        control={
            "ip_to_project": {"10.0.0.2": "proj_1", "10.0.0.3": "proj_2"},
            "ignore_hosts": ["llm.internal.local", "*.openai.example"],
        },
        policy=policy_v1,
    )
    addon = se.ScopeEnforcerAddon(clock=lambda: now[0])
    addon.reload(tmp_path)

    # beta.example blocked under v1
    f1 = make_flow("beta.example", "/")
    addon.requestheaders(f1)
    assert f1.response.status_code == 403
    assert json.loads(f1.response.content)["policy_version"] == 1

    # Corrupt file keeps v1 in force after reload interval elapses
    (tmp_path / se.SCOPE_POLICY_FILE).write_text("{not-json")
    now[0] += se.RELOAD_SECONDS + 0.1
    f2 = make_flow("beta.example", "/")
    addon.requestheaders(f2)
    assert f2.response.status_code == 403
    assert json.loads(f2.response.content)["policy_version"] == 1

    # Atomic replace with v2: within RELOAD_SECONDS, disk reload is throttled
    policy_v2 = {
        "projects": {
            "proj_1": {
                "policy_version": 2,
                "enforce_scope": True,
                "in_scope_domains": ["beta.example"],
            }
        }
    }
    staged = tmp_path / ".policy.tmp"
    staged.write_text(json.dumps(policy_v2))
    staged.replace(tmp_path / se.SCOPE_POLICY_FILE)

    f_throttled = make_flow("beta.example", "/")
    addon.requestheaders(f_throttled)
    assert f_throttled.response.status_code == 403  # throttled: still on v1

    # Once RELOAD_SECONDS elapses, v2 is loaded: allows beta.example and blocks alpha.example
    now[0] += se.RELOAD_SECONDS + 0.1
    f3 = make_flow("beta.example", "/")
    addon.requestheaders(f3)
    assert f3.response is None

    f4 = make_flow("alpha.example", "/")
    addon.requestheaders(f4)
    assert f4.response.status_code == 403
    assert json.loads(f4.response.content)["policy_version"] == 2

    # Removing policy file fails closed for managed projects once reload interval elapses
    (tmp_path / se.SCOPE_POLICY_FILE).unlink()
    now[0] += se.RELOAD_SECONDS + 0.1
    f5 = make_flow("alpha.example", "/")
    addon.requestheaders(f5)
    assert f5.response is not None
    assert f5.response.status_code == 403
    assert json.loads(f5.response.content)["error"] == "policy_unsynced"

    # Unattributed traffic and ignore_hosts remain allowed when policy file is removed
    f_unattributed = make_flow("alpha.example", "/", ip="10.99.99.99")
    addon.requestheaders(f_unattributed)
    assert f_unattributed.response is None

    f_ignored = make_flow("llm.internal.local", "/v1/chat/completions", method="POST")
    addon.requestheaders(f_ignored)
    assert f_ignored.response is None


def test_browser_guard_literal_ip_connect_defers_to_sni_at_requestheaders(tmp_path):
    policy = {
        "intercept_rules": {
            "allow": {},
            "block": {"cidr": ["169.254.169.254/32"]},
        },
        "projects": {
            "proj_1": {
                "policy_version": 7,
                "enforce_scope": True,
                "in_scope_domains": ["target.example"],
                "in_scope_cidrs": [],
                "out_of_scope_cidrs": ["198.51.100.0/24"],
            }
        },
    }
    addon = make_addon(tmp_path, policy=policy)

    # Literal IP CONNECT for a domain-scoped project is allowed at http_connect before SNI arrives
    f_conn = make_flow("93.184.216.34", method="CONNECT")
    addon.http_connect(f_conn)
    assert f_conn.response is None

    # Explicit intercept block CIDR and out_of_scope CIDR are STILL blocked at http_connect
    for blocked_ip, expected_reason in (
        ("169.254.169.254", "intercept_blocked"),
        ("198.51.100.42", "out_of_scope"),
    ):
        f_bad_conn = make_flow(blocked_ip, method="CONNECT")
        addon.http_connect(f_bad_conn)
        assert f_bad_conn.response is not None
        assert f_bad_conn.response.status_code == 403
        assert json.loads(f_bad_conn.response.content)["error"] == expected_reason

    # At requestheaders, TLS SNI is evaluated against in_scope_domains:
    # 1. In-scope SNI -> allowed
    f_ok = make_flow("93.184.216.34", "/api/orders", sni="app.target.example")
    addon.requestheaders(f_ok)
    assert f_ok.response is None

    # 2. Out-of-scope SNI -> 403 out_of_scope
    f_evil = make_flow("93.184.216.34", "/steal", sni="evil.other.example")
    addon.requestheaders(f_evil)
    assert f_evil.response is not None
    assert f_evil.response.status_code == 403
    assert json.loads(f_evil.response.content)["error"] == "out_of_scope"

    # 3. Bare literal IP with no SNI at requestheaders -> 403 out_of_scope
    f_bare_ip = make_flow("93.184.216.34", "/direct")
    addon.requestheaders(f_bare_ip)
    assert f_bare_ip.response is not None
    assert f_bare_ip.response.status_code == 403
    assert json.loads(f_bare_ip.response.content)["error"] == "out_of_scope"


def test_done_cancels_watcher_task(tmp_path):
    addon = make_addon(tmp_path, policy={"projects": {}})

    async def run():
        addon.watcher = asyncio.create_task(asyncio.sleep(60))
        addon.done()
        assert addon.watcher is None
        await asyncio.sleep(0)

    asyncio.run(run())


def test_short_circuit_causes_downstream_noise_governor_to_skip(tmp_path):
    policy = {
        "projects": {
            "proj_1": {
                "policy_version": 1,
                "enforce_scope": True,
                "in_scope_domains": ["allowed.example"],
            }
        }
    }
    enforcer = make_addon(tmp_path, policy=policy)
    governor = ng.NoiseGovernorAddon()
    governor.reload(tmp_path)

    f = make_flow("blocked.example", "/secret")
    enforcer.requestheaders(f)
    assert f.response is not None
    assert f.response.status_code == 403

    # Downstream noise governor sees flow.response is already set and skips it.
    asyncio.run(governor.requestheaders(f))
    assert "noise_route" not in f.metadata
    governor.response(f)
    assert governor.controller.telemetry_snapshot() == {}


def test_managed_project_with_missing_or_unsynced_policy_fails_closed(tmp_path):
    # Policy exists for proj_1 only; proj_2 (10.0.0.3) is attributed in _control.json
    # but absent from _scope_policy.json -> fail closed.
    policy = {
        "projects": {
            "proj_1": {
                "policy_version": 1,
                "enforce_scope": True,
                "in_scope_domains": ["target.example"],
            }
        }
    }
    addon = make_addon(tmp_path, policy=policy)

    # proj_1 is synced and allowed on target.example
    f_ok = make_flow("target.example", "/ok", ip="10.0.0.2")
    addon.requestheaders(f_ok)
    assert f_ok.response is None

    # proj_2 is managed but unsynced -> denied at both requestheaders and http_connect
    f_req = make_flow("target.example", "/secret", ip="10.0.0.3")
    addon.requestheaders(f_req)
    assert f_req.response is not None
    assert f_req.response.status_code == 403
    assert json.loads(f_req.response.content)["error"] == "policy_unsynced"

    f_conn = make_flow("target.example", method="CONNECT", ip="10.0.0.3")
    addon.http_connect(f_conn)
    assert f_conn.response is not None
    assert f_conn.response.status_code == 403
    assert json.loads(f_conn.response.content)["error"] == "policy_unsynced"
    assert addon.blocked_count("proj_2", "policy_unsynced") == 2

    # ignore_hosts bypass still works even for an unsynced managed project
    f_llm = make_flow("llm.internal.local", "/v1/messages", method="POST", ip="10.0.0.3")
    addon.requestheaders(f_llm)
    assert f_llm.response is None

    # Unattributed source IP (project_id is None) remains allowed per contract
    f_unattr = make_flow("target.example", "/", ip="10.99.99.99")
    addon.requestheaders(f_unattr)
    assert f_unattr.response is None

    # When _scope_policy.json never existed at all, managed projects also fail closed
    empty_dir = tmp_path / "no_policy_dir"
    empty_dir.mkdir()
    addon_empty = make_addon(empty_dir, policy=None)
    f_missing = make_flow("target.example", "/", ip="10.0.0.2")
    addon_empty.requestheaders(f_missing)
    assert f_missing.response is not None
    assert f_missing.response.status_code == 403
    assert json.loads(f_missing.response.content)["error"] == "policy_unsynced"


def test_corrupt_policy_file_on_first_load_fails_closed(tmp_path):
    write_files(
        tmp_path,
        control={
            "ip_to_project": {"10.0.0.2": "proj_1"},
            "ignore_hosts": ["llm.internal.local"],
        },
    )
    (tmp_path / se.SCOPE_POLICY_FILE).write_text("{corrupt-json-on-startup")

    addon = se.ScopeEnforcerAddon()
    addon.reload(tmp_path)

    # Managed project fails closed at both http_connect and requestheaders
    f_conn = make_flow("target.example", method="CONNECT", ip="10.0.0.2")
    addon.http_connect(f_conn)
    assert f_conn.response is not None
    assert f_conn.response.status_code == 403
    assert json.loads(f_conn.response.content)["error"] == "policy_unsynced"

    f_req = make_flow("target.example", "/", ip="10.0.0.2")
    addon.requestheaders(f_req)
    assert f_req.response is not None
    assert f_req.response.status_code == 403
    assert json.loads(f_req.response.content)["error"] == "policy_unsynced"

    # ignore_hosts remain allowed
    f_llm = make_flow("llm.internal.local", "/v1/chat", method="POST", ip="10.0.0.2")
    addon.requestheaders(f_llm)
    assert f_llm.response is None

    # Once a valid policy file is written, the next reload recovers immediately
    valid_policy = {
        "projects": {
            "proj_1": {
                "policy_version": 1,
                "enforce_scope": True,
                "in_scope_domains": ["target.example"],
            }
        }
    }
    (tmp_path / se.SCOPE_POLICY_FILE).write_text(json.dumps(valid_policy))
    f_recovered = make_flow("target.example", "/ok", ip="10.0.0.2")
    addon.requestheaders(f_recovered)
    assert f_recovered.response is None


def test_scope_enforcer_and_identity_injection_pipeline_preserves_403_and_strips_grant(tmp_path):
    ii = _load("identity_injection")

    class _Headers:
        def __init__(self, pairs):
            self._fields = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in pairs]

        @property
        def fields(self):
            return tuple(self._fields)

        def get_all(self, name):
            target = name.lower().encode("latin-1")
            return [v.decode("latin-1") for k, v in self._fields if k.lower() == target]

        def __contains__(self, name):
            target = name.lower().encode("latin-1")
            return any(k.lower() == target for k, _ in self._fields)

        def __delitem__(self, name):
            target = name.lower().encode("latin-1")
            self._fields = [(k, v) for k, v in self._fields if k.lower() != target]

        def __setitem__(self, name, value):
            del self[name]
            self._fields.append((name.encode("latin-1"), value.encode("latin-1")))

    policy = {
        "projects": {
            "proj_1": {
                "policy_version": 2,
                "enforce_scope": True,
                "in_scope_domains": ["allowed.example"],
            }
        }
    }
    enforcer = make_addon(tmp_path, policy=policy)
    identity = ii.IdentityInjection()
    lookup_calls = []

    def unexpected_lookup(*args, **kwargs):
        lookup_calls.append((args, kwargs))
        return {"site": "https://blocked.example", "cookie": "sid=secret", "account": "A", "version": "v1"}, None

    identity.lookup = unexpected_lookup

    flow = make_flow("blocked.example", "/private", ip="10.0.0.2")
    flow.request.headers = _Headers(
        [
            ("Host", "blocked.example"),
            ("X-CyberAgent-Identity", "cai_" + "a" * 43),
        ]
    )
    flow.request.pretty_url = "https://blocked.example/private"

    # 1. Scope enforcer blocks out-of-scope request with 403
    enforcer.requestheaders(flow)
    assert flow.response is not None
    assert flow.response.status_code == 403
    original_response = flow.response
    assert json.loads(original_response.content)["error"] == "out_of_scope"

    # 2. Identity injection runs downstream: strips grant header, skips lookup,
    #    preserves original 403 response, and injects no credentials.
    asyncio.run(identity.requestheaders(flow))
    assert flow.response is original_response
    assert flow.response.status_code == 403
    assert json.loads(flow.response.content)["error"] == "out_of_scope"
    assert lookup_calls == []
    assert "x-cyberagent-identity" not in flow.request.headers
    assert "cookie" not in flow.request.headers
    assert "authorization" not in flow.request.headers
    assert "identity_secrets" not in flow.metadata
    assert "needs_whole_response" not in flow.metadata
