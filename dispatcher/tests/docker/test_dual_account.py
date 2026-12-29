"""Opt-in live project page -> Cyber -> Dispatcher -> offline BetterWright/Chromium."""

import json
import os
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import docker
import httpx
import pytest
import uvicorn
from dispatcher_contracts import AgentRunSpecV1
from docker.types import Mount

from agent_dispatcher.api.app import create_app
from agent_dispatcher.runs.browser import BrowserService
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.docker.runtime import LABEL_DEPLOYMENT, DockerRuntime


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.mark.skipif(
    not os.getenv("DUAL_ACCOUNT_WORKER_IMAGE")
    or not os.getenv("CYBER_AGENT_SCHEMA_TEST_DATABASE_URL"),
    reason="requires local worker image, disposable MySQL and built web frontend",
)
def test_dual_account(config, database, tmp_path):
    root = Path(__file__).resolve().parents[2]
    cyber = root.parent / "server"
    docker_client = docker.from_env()
    config.deployment_id = "dual-" + uuid.uuid4().hex[:16]
    site = Path(__file__).with_name("dual_account_site.mjs")
    mounts = [
        Mount("/tmp/dual_account_site.mjs", str(site), type="bind", read_only=True)
    ]
    profile = config.runtime_profiles["dast-local"]
    profile.image = docker_client.images.get(os.environ["DUAL_ACCOUNT_WORKER_IMAGE"]).id
    profile.egress_policy = "restricted"
    profile.env = {
        "CYBER_AGENT_BROWSER_SERVICE": "1",
        "CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX": "disabled",
    }
    profile.options = {
        "browser_state_volume": True,
        "init": True,
        "shm_size": "512m",
        "command": ["node", "/tmp/dual_account_site.mjs"],
        "mounts": mounts,
    }
    dport, cport = port(), port()
    dispatch, business = f"http://127.0.0.1:{dport}", f"http://127.0.0.1:{cport}"
    config.clients["cyber-agent"].callbacks["local"].base_url = (
        business + "/internal/dispatcher"
    )
    runtime = DockerRuntime(database, config, client=docker_client)
    service = RunService(database, config)
    browsers = BrowserService(service, runtime)
    app = create_app(
        config,
        database=database,
        daemon=SimpleNamespace(runtime=runtime, service=service),
    )
    server = uvicorn.Server(
        uvicorn.Config(
            app, host="127.0.0.1", port=dport, lifespan="off", access_log=False
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    spec_file = tmp_path / "specs.json"
    proc = subprocess.Popen(
        [
            "uv",
            "run",
            "--no-sync",
            "python",
            "tests/integration/dual_account_server.py",
            str(spec_file),
            str(cport),
            dispatch,
        ],
        cwd=cyber,
        env={
            **os.environ,
            "PYTHONPATH": str(cyber),
            "CYBER_AGENT_FEISHU_WEBHOOK_URL": "",
            "CYBER_AGENT_PUBLIC_URL": "",
            "CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE": "dast-local",
        },
    )
    try:
        for _ in range(150):
            assert proc.poll() is None, "business server exited"
            try:
                if httpx.get(business + "/health").status_code == 200:
                    break
            except httpx.ConnectError:
                pass
            time.sleep(0.2)
        specs = [
            AgentRunSpecV1.model_validate(item)
            for item in json.loads(spec_file.read_text())
        ]
        project = specs[0].correlation.project_id

        def operator(mode):
            subprocess.run(
                [
                    "node",
                    "tests/browser/live/dual-account.mjs",
                    business,
                    project,
                    mode,
                ],
                cwd=root.parent / "web",
                check=True,
                timeout=160,
            )

        operator("prepare")
        obj = None
        for step, spec in enumerate(specs, 1):
            service.create(spec, client_id="cyber-agent")
            claim = service.claim_next("fixture")
            assert claim and claim.run_id == spec.run_id
            env = runtime.ensure("cyber-agent", spec.runtime)
            service.remember_environment(claim, environment_id=env.id)
            receipt = browsers.acquire(claim, env)
            headers = {"Authorization": "Bearer " + claim.tool_token}
            worker = dispatch + "/v1/runtime/runs/" + claim.run_id

            def call(account, args, tool="browser"):
                body = {
                    "attempt": 1,
                    "operation": "call",
                    "epoch": receipt["epoch"],
                    "request_id": uuid.uuid4().hex,
                    "arguments": {"tool": tool, "arguments": args},
                }
                if account:
                    body["arguments"]["account"] = account
                return httpx.post(
                    worker + "/browser", headers=headers, json=body, timeout=70
                )

            def fetch(account, path, method="GET"):
                code = (
                    "return await page.evaluate(async () => {const r=await fetch("
                    + json.dumps(path)
                    + ",{method:"
                    + json.dumps(method)
                    + "});return [r.status,await r.json()];});"
                )
                response = call(account, {"code": code})
                response.raise_for_status()
                result = response.json()["result"]
                assert result["details"]["ok"], result["content"][0]["text"]
                return json.loads(result["content"][0]["text"])["result"]

            assert fetch(None, "/me") == [200, {"actor": "alice"}]
            assert fetch("B", "/me") == [200, {"actor": "bob"}]
            if step == 1:
                prep = httpx.post(
                    business + f"/api/projects/{project}/login/prepare",
                    json={"account": "A"},
                    timeout=65,
                )
                # Preparation never preempts the browser this Run holds.
                assert prep.status_code == 409
                assert "AI 正在使用浏览器" in prep.json()["detail"]
                assert call("B", {"code": "return 1"}).status_code == 200
                for account, user in (("A", "alice"), ("B", "bob")):
                    name = "identity-" + user
                    initialized = call(
                        account,
                        {
                            "operation": "initialize",
                            "name": name,
                            "requirements": [
                                {
                                    "id": "identity",
                                    "description": "Fixture account visible on /me",
                                }
                            ],
                        },
                        "browser_evidence",
                    )
                    assert initialized.json()["result"]["details"]["initialized"]
                    proof = call(
                        account,
                        {
                            "operation": "prove",
                            "proofs": [
                                {
                                    "id": "identity",
                                    "evidence": f"The current /me page visibly identifies the authenticated fixture user as {user}.",
                                }
                            ],
                        },
                        "browser_evidence",
                    )
                    details = proof.json()["result"]["details"]
                    assert details["ok"]
                    path = next(
                        a["originalPath"]
                        for a in details["artifacts"]
                        if a["kind"] == "proof"
                    )
                    assert ("/account-b/" in path) == (account == "B")
                status, data = fetch("A", "/objects", "POST")
                assert status == 201 and data["owner"] == "alice"
                obj = data["object"]
                assist = httpx.post(
                    worker + "/tools",
                    headers=headers,
                    timeout=65,
                    json={
                        "attempt": 1,
                        "tool_call_id": "fixture-login-b",
                        "tool_name": "browser_login",
                        "arguments": {
                            "action": "request_credential",
                            "account": "B",
                            "text": "确认账号 B",
                        },
                    },
                )
                assert assist.status_code == 200, assist.text
                req = assist.json()
                assert req["pending"] and req["scope"] == "project-b"
                assert call("A", {"code": "return 1"}).status_code == 409
                operator("assist")
                resumed = httpx.get(
                    worker + "/tool-waits/" + req["request_id"],
                    params={"attempt": 1},
                    headers=headers,
                )
                assert resumed.json()["status"] == "handed_back", resumed.text
            assert fetch("B", obj) == [403, {"error": "forbidden"}]
            assert fetch("A", obj) == [
                200,
                {"owner": "alice", "value": "private fixture"},
            ]
            print(f"Step {step}: /me=alice,bob; {obj}: B=403 A=200", flush=True)
            browsers.release(claim.run_id, claim.attempt)
            service.cancel(
                claim.run_id,
                "cyber-agent",
                "fixture step finished",
                environment_action="retain",
            )
    finally:
        proc.terminate()
        proc.wait(timeout=20)
        server.should_exit = True
        thread.join(timeout=10)
        app.state.live_tools.close()
        only_test = {"label": f"{LABEL_DEPLOYMENT}={config.deployment_id}"}
        for container in docker_client.containers.list(all=True, filters=only_test):
            container.remove(force=True)
        for volume in docker_client.volumes.list(filters=only_test):
            volume.remove()
        docker_client.close()
