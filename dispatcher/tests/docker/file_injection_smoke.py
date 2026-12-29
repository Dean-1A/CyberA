"""Opt-in Docker regression: file injection must not block another session.

Uses an existing non-root worker image, no network, and a disposable container.
Run: python tests/docker/file_injection_smoke.py --image <worker-image>
"""

from __future__ import annotations

import argparse
import json
import uuid
from unittest.mock import patch

import docker
from dispatcher_contracts import RuntimeKind, RuntimeSpec

from agent_dispatcher.config import (
    DispatcherConfig,
    DockerBackendConfig,
    RuntimeProfileConfig,
)
from agent_dispatcher.persistence import Database
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runtimes.docker.runtime import (
    LABEL_DEPLOYMENT,
    LABEL_NAMESPACE,
    DockerRuntime,
)
from agent_dispatcher.runtimes.pool_process import LAUNCHER, PoolProcessController


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="cyberagent-dast-worker:project-browser")
    args = parser.parse_args()
    owner = "file-injection-smoke-" + uuid.uuid4().hex
    client = docker.from_env()
    client.images.get(args.image)  # Never pull an image.
    database = Database("sqlite:///:memory:")
    config = DispatcherConfig(
        deployment_id=owner, namespace=owner, docker=DockerBackendConfig(),
        clients={}, worker_profiles={}, runtime_profiles={
            "smoke": RuntimeProfileConfig(
                backend=RuntimeKind.DOCKER, image=args.image,
                egress_policy="restricted", options={"init": True},
            )
        },
    )
    runtime = DockerRuntime(database, config, client=client)
    environment = None

    def ref(label):
        paths = RunPaths.for_attempt(f"{owner}/{label}", 1)
        return {
            "id": label, "path": paths.home + "/.pi/agent/dispatcher/session.jsonl",
            "home": paths.home, "cwd": paths.work, "initialized": False,
        }

    try:
        environment = runtime.ensure("smoke", RuntimeSpec(
            kind=RuntimeKind.DOCKER, profile="smoke", environment_key=owner,
        ))
        container = client.containers.get(environment.external_id)
        assert container.attrs["Config"]["User"] not in {"", "root", "0"}
        controller = PoolProcessController(runtime)
        controller.prepare_session(environment, ref("baseline"))
        result = container.exec_run(["chmod", "0700", "/tmp/agent-dispatcher"])
        assert result.exit_code == 0

        def directory_state():
            result = container.exec_run([
                "stat", "-c", "%u:%g:%a", "/tmp", "/tmp/agent-dispatcher",
                "/tmp/agent-dispatcher/runs",
            ])
            assert result.exit_code == 0
            return result.output

        before = directory_state()
        prepared = []
        original = client.api.put_archive

        def during_upload(*upload_args, **upload_kwargs):
            accepted = original(*upload_args, **upload_kwargs)
            assert accepted
            # Hold the exact interval before write_text's ownership repair.
            # The old directory headers changed these parents to root here.
            assert directory_state() == before
            session = ref("parallel")
            result = container.exec_run([
                "python3", LAUNCHER, "session", session["path"], session["id"],
                environment.external_id,
                json.dumps({
                    "home": session["home"], "cwd": session["cwd"],
                    "allow_create": True,
                }),
            ])
            assert result.exit_code == 0, result.output.decode(errors="replace")
            assert json.loads(result.output)["id"] == "parallel"
            prepared.append(True)
            return accepted

        target = RunPaths.for_attempt(f"{owner}/injected", 1).prompt
        with patch.object(client.api, "put_archive", side_effect=during_upload):
            runtime.write_text(environment, target, "public-smoke-marker")
        assert prepared == [True]
        assert directory_state() == before
        assert runtime.read_text(environment, target) == "public-smoke-marker"
        result = container.exec_run(["sh", "-c", 'test -w "$1" && test -w "$2"',
                                     "smoke", target, str(RunPaths.for_attempt(f"{owner}/injected", 1).root)])
        assert result.exit_code == 0
        print(json.dumps({"ownership_preserved": True, "parallel_session_initialized": True,
                          "new_file_writable": True}), flush=True)
    finally:
        if environment is not None:
            container = client.containers.get(environment.external_id)
            labels = container.attrs["Config"].get("Labels") or {}
            assert labels[LABEL_DEPLOYMENT] == labels[LABEL_NAMESPACE] == owner
            runtime.destroy(environment)
        runtime.close()
        database.close()


if __name__ == "__main__":
    main()
