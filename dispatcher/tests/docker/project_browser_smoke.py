"""Opt-in real Docker stdin relay -> browser service -> Chromium, with invented page data.

Run from dispatcher/ with its Python and PYTHONPATH=src:../packages/dispatcher-contracts/src.
Uses an existing image, no image pull, no target network, and only test-owned resources.
"""

import argparse
import json
import signal
import time
import uuid
from pathlib import Path

import docker
from dispatcher_contracts import RuntimeSpec
from docker.types import Mount

from agent_dispatcher.config import (
    DispatcherConfig,
    DockerBackendConfig,
    RuntimeProfileConfig,
)
from agent_dispatcher.persistence import Database
from agent_dispatcher.runtimes.docker.runtime import (
    LABEL_BROWSER_STATE,
    LABEL_DEPLOYMENT,
    LABEL_IDENTITY,
    LABEL_MANAGED,
    LABEL_NAMESPACE,
    DockerRuntime,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--image", required=True, help="Existing local Worker image; never pulled"
    )
    parser.add_argument(
        "--seccomp-profile", type=Path,
        help="Docker seccomp JSON permitting Chromium user namespaces",
    )
    args = parser.parse_args()
    client = docker.from_env()
    image = client.images.get(args.image)
    assert image.attrs["Config"]["User"] == "kali"
    token = "project-browser-smoke-" + uuid.uuid4().hex
    project = "proj_" + uuid.uuid4().hex
    source = Path(__file__).resolve().parents[2] / "deploy/local_data/browser"
    modules = [
        "browser-service-client",
        "browser-service-server",
        "browser-service-core",
        "browser-service-protocol",
        "browser-service-backend",
        "native-tools",
        "browser-identity",
    ]
    mounts = []
    for name in modules:
        file = source / f"{name}.mjs"
        assert file.is_file() and file.resolve().parent == source.resolve()
        mounts.append(
            Mount(
                f"/opt/cyberagent-browser/{file.name}",
                str(file),
                type="bind",
                read_only=True,
            )
        )
    config = DispatcherConfig(
        deployment_id=token,
        namespace=token,
        docker=DockerBackendConfig(),
        clients={},
        worker_profiles={},
        runtime_profiles={
            "fixture": RuntimeProfileConfig(
                backend="docker",
                image=image.id,
                egress_policy="restricted",
                env={
                    "CYBER_AGENT_BROWSER_SERVICE": "1",
                    "CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX": "enabled",
                },
                options={
                    "command": ["node", "/opt/cyberagent-browser/browser-service-server.mjs"],
                    "init": True,
                    "mounts": mounts,
                    "browser_state_volume": True,
                    "shm_size": "512m",
                },
            )
        },
    )
    if args.seccomp_profile:
        seccomp = json.loads(args.seccomp_profile.read_text())
        assert seccomp["defaultAction"] == "SCMP_ACT_ERRNO"
        config.runtime_profiles["fixture"].options["security_opt"] = [
            "seccomp=" + json.dumps(seccomp)
        ]
    database = Database("sqlite:///:memory:")
    runtime = DockerRuntime(database, config, client=client)
    spec = RuntimeSpec(
        kind="docker", profile="fixture", environment_key=f"cyber-agent/{project}"
    )
    identity = runtime.external_identity("fixture", spec.environment_key)
    filters = {"label": [f"{LABEL_DEPLOYMENT}={token}", f"{LABEL_NAMESPACE}={token}"]}

    def owned(resource, volume=False):
        resource.reload()
        labels = (
            resource.attrs.get("Labels")
            if volume
            else resource.attrs["Config"].get("Labels")
        )
        assert labels[LABEL_MANAGED] == "true"
        assert labels[LABEL_DEPLOYMENT] == labels[LABEL_NAMESPACE] == token
        assert labels[LABEL_IDENTITY] == identity
        if volume:
            assert labels[LABEL_BROWSER_STATE] == "true"
        return resource

    def deadline(_signum, _frame):
        raise TimeoutError("project browser smoke exceeded 240 seconds")

    previous_alarm = signal.signal(signal.SIGALRM, deadline)
    signal.alarm(240)
    try:
        environment = runtime.ensure("fixture", spec)
        owned(client.containers.get(environment.external_id))

        def command(operation, step="i001", epoch=None, **arguments):
            value = {
                "operation": operation,
                "project_id": project,
                "run_id": f"{project}/g001/execute/{step}",
                "attempt": 1,
                "request_id": uuid.uuid4().hex,
                "arguments": arguments,
            }
            if epoch is not None:
                value["epoch"] = epoch
            return runtime.browser_request(environment, value)

        # Startup control is idempotent; never retry a page mutation here.
        for _ in range(30):
            claimed = command("claim")
            if claimed["ok"]:
                break
            time.sleep(0.1)
        assert claimed["ok"], claimed
        epoch = claimed["result"]["epoch"]
        assert command("claim", step="i002")["error"]["code"] == "browser_busy"
        page = '<h1 id="state">signed out</h1><form onsubmit="event.preventDefault();document.getElementById(\'state\').textContent=\'fixture-user\'"><input id="name"><button>Sign in</button></form>'
        result = command(
            "call",
            epoch=epoch,
            tool="browser",
            arguments={
                "code": f"await page.setContent({json.dumps(page)}); await page.locator('#name').focus(); return await page.title();"
            },
        )
        assert result["ok"] and result["result"]["details"]["ok"], result
        assert command("takeover", epoch=epoch)["ok"]
        assert command("human", epoch=epoch, action="type", text="fixture-user")["ok"]
        assert command("human", epoch=epoch, action="press", text="Enter")["ok"]
        shot = command("human", epoch=epoch, action="screenshot")
        assert shot["ok"] and len(shot["result"]["image"]) > 100
        assert command("handback", epoch=epoch)["ok"]
        assert command("release", epoch=epoch)["result"]["released"]
        claimed = command("claim", step="i002")
        assert claimed["ok"]
        new_epoch = claimed["result"]["epoch"]
        assert new_epoch != epoch
        result = command(
            "call",
            step="i002",
            epoch=new_epoch,
            tool="browser",
            arguments={"code": "return await page.locator('#state').textContent();"},
        )
        assert result["ok"] and result["result"]["details"]["ok"], result
        assert (
            json.loads(result["result"]["content"][0]["text"])["result"]
            == "fixture-user"
        )
        assert command("release", step="i002", epoch=new_epoch)["result"]["released"]
        runtime.stop(environment)
        assert runtime.get(environment.id).state.value == "stopped"
        print(
            json.dumps(
                {
                    "result": "PASS",
                    "gate": "real-docker-stdin-service-chromium",
                    "image": image.id,
                    "same_page": True,
                    "chromium_sandbox": True,
                }
            )
        )
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous_alarm)
        for container in client.containers.list(all=True, filters=filters):
            owned(container).remove(force=True)
        for volume in client.volumes.list(filters=filters):
            owned(volume, volume=True).remove()
        assert not client.containers.list(all=True, filters=filters)
        assert not client.volumes.list(filters=filters)
        database.close()
        client.close()


if __name__ == "__main__":
    main()
