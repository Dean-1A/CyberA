"""Model-only egress policy; no real provider or project container is used."""

import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.config import DispatcherConfig, WorkerProfileConfig
from agent_dispatcher.runs.paths import RunPaths
from tests.fixtures.llm_pool import claim, enqueue, service_for
from tests.fixtures.llm_pool import pool_db as pool_db
from tests.unit.agents.test_pi_model_resume import pinned_pi as pinned_pi


def test_policy_defaults_and_validates():
    profile = WorkerProfileConfig(driver="pi", runtime_profiles=["runtime"])
    assert profile.model_proxy_policy == "inherit"
    assert WorkerProfileConfig(
        driver="pi", runtime_profiles=["runtime"], model_proxy_policy="direct"
    ).model_proxy_policy == "direct"
    with pytest.raises(ValidationError):
        WorkerProfileConfig(
            driver="pi", runtime_profiles=["runtime"], model_proxy_policy="sideways"
        )


def test_proxy_policy_cannot_be_shadowed_in_profile_env(config):
    payload = config.model_dump(mode="python")
    payload["worker_profiles"]["pi-primary"]["env"] = {
        "PI_MODEL_PROXY_POLICY": "direct"
    }
    with pytest.raises(ValueError, match="configure model_proxy_policy"):
        DispatcherConfig.model_validate(payload)


@pytest.mark.parametrize("policy", ["inherit", "direct"])
def test_pool_injects_policy_without_changing_proxy_environment(
    pool_db, config, run_spec, policy
):
    service = service_for(pool_db, config)
    worker = service.config.worker_profiles["pi-primary"]
    worker.model_proxy_policy = policy
    worker.env.update({
        "HTTP_PROXY": "http://target-proxy.invalid:1234",
        "HTTPS_PROXY": "http://target-proxy.invalid:1234",
        "NO_PROXY": "localhost,dispatcher",
    })
    before = worker.model_copy(deep=True)
    enqueue(service, run_spec, "model-proxy")
    profile = service.pool.profile(claim(service))
    assert profile.env["PI_MODEL_PROXY_POLICY"] == policy
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
        assert profile.env[name] == before.env[name]
    assert worker == before
    assert "PI_MODEL_PROXY_POLICY" not in worker.env


def probe(monkeypatch, policy):
    for name, value in {
        "PI_API": "openai-completions", "PI_BASE_URL": "https://gateway.invalid/v1",
        "PI_MODEL": "fixture-model", "PI_API_KEY": "fixture-secret",
        "HTTP_PROXY": "http://target-proxy.invalid:1234",
        "HTTPS_PROXY": "http://target-proxy.invalid:1234", "NO_PROXY": "localhost",
    }.items():
        monkeypatch.setenv(name, value)
    if policy is None:
        monkeypatch.delenv("PI_MODEL_PROXY_POLICY", raising=False)
    else:
        monkeypatch.setenv("PI_MODEL_PROXY_POLICY", policy)
    original = os.environ.copy()
    inherited = Mock()
    direct = Mock()
    handler = Mock()
    opener = Mock(return_value=Mock(open=direct))
    monkeypatch.setattr("urllib.request.urlopen", inherited)
    monkeypatch.setattr("urllib.request.ProxyHandler", handler)
    monkeypatch.setattr("urllib.request.build_opener", opener)
    return inherited, direct, handler, opener, original


@pytest.mark.parametrize("policy", [None, "inherit"])
def test_probe_inherit_keeps_original_urlopen(monkeypatch, policy):
    inherited, direct, handler, opener, original = probe(monkeypatch, policy)
    exec(PiDriver().healthcheck(None)[2], {"__name__": "__main__"})
    request = inherited.call_args.args[0]
    assert request.full_url == "https://gateway.invalid/v1/chat/completions"
    assert inherited.call_args.kwargs == {"timeout": 30}
    assert json.loads(request.data)["messages"] == [{"role": "user", "content": "ping"}]
    assert not direct.called and not handler.called and not opener.called
    assert os.environ == original


def test_probe_direct_uses_dedicated_proxyless_opener(monkeypatch):
    inherited, direct, handler, opener, original = probe(monkeypatch, "direct")
    exec(PiDriver().healthcheck(None)[2], {"__name__": "__main__"})
    handler.assert_called_once_with({})
    opener.assert_called_once_with(handler.return_value)
    assert direct.call_args.kwargs == {"timeout": 30}
    assert not inherited.called
    assert os.environ == original


def test_probe_invalid_policy_fails_without_network(monkeypatch, capsys):
    inherited, direct, handler, opener, _ = probe(monkeypatch, "sideways")
    # Both the original probe and the independently extended error reporter
    # must fail closed; this test does not require that unrelated reporter patch.
    with pytest.raises((SystemExit, ValueError)) as error:
        exec(PiDriver().healthcheck(None)[2], {"__name__": "__main__"})
    assert not inherited.called and not direct.called
    assert not handler.called and not opener.called
    assert "invalid PI_MODEL_PROXY_POLICY" in (capsys.readouterr().out + str(error.value))


def test_transport_module_is_in_runtime_files():
    paths = RunPaths.for_attempt("fixture-run", 1)
    files = PiDriver().runtime_files(paths, run_id="fixture-run")
    transport = files["/opt/agent-dispatcher/model-transport.ts"]
    assert "getPackageDir" in transport
    assert "setGlobalDispatcher" not in transport
    assert "open.bigmodel.cn" not in transport
    assert "modelTransportFetch" in files["/opt/agent-dispatcher/pi_provider.ts"]


def test_probe_real_loopback_proxy_and_direct_routes(monkeypatch, capsys):
    calls = {"proxy": 0, "gateway": 0}

    def handler(kind, status):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                calls[kind] += 1
                self.send_response(status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        return Handler

    servers = [
        ThreadingHTTPServer(("127.0.0.1", 0), handler("proxy", 407)),
        ThreadingHTTPServer(("127.0.0.1", 0), handler("gateway", 200)),
    ]
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for thread in threads:
        thread.start()
    try:
        proxy, gateway = servers
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server_port}")
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.setenv(name, "")
        for name, value in {
            "PI_API": "openai-completions",
            "PI_BASE_URL": f"http://127.0.0.1:{gateway.server_port}/v1",
            "PI_MODEL": "fixture-model", "PI_API_KEY": "fixture-secret",
        }.items():
            monkeypatch.setenv(name, value)
        # Isolate urllib's normal environment opener within this fixture only.
        monkeypatch.setattr("urllib.request._opener", None)
        command = PiDriver().healthcheck(None)[2]
        monkeypatch.setenv("PI_MODEL_PROXY_POLICY", "inherit")
        with pytest.raises(SystemExit):
            exec(command, {"__name__": "__main__"})
        assert json.loads(capsys.readouterr().out)["http_status"] == 407
        assert calls == {"proxy": 1, "gateway": 0}
        monkeypatch.setenv("PI_MODEL_PROXY_POLICY", "direct")
        before = os.environ.copy()
        exec(command, {"__name__": "__main__"})
        assert calls == {"proxy": 1, "gateway": 1}
        assert os.environ == before
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join()


def test_pinned_pi_loader_model_and_business_proxy_policy(pinned_pi):
    root = next(
        p for p in Path(pinned_pi).resolve().parents if (p / "package.json").is_file()
    )
    project = Path(__file__).resolve().parents[3]
    fixture = project / "tests/fixtures/pi-model-proxy-policy.mjs"
    runtime = project / "src/agent_dispatcher/agents/pi"
    result = subprocess.run(
        ["node", str(fixture), str(root), str(runtime)],
        capture_output=True, text=True, timeout=45,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert json.loads(result.stdout.splitlines()[-1])["actualPiCli"] is True
