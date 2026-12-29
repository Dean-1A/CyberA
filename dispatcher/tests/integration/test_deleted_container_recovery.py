"""Real Docker deletion proof with a disposable container; never calls an LLM."""

import os
from uuid import uuid4

import pytest
from dispatcher_contracts import RuntimeKind

from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.docker.runtime import DockerRuntime
from agent_dispatcher.runtimes.pool_process import PoolProcess, PoolProcessController
from tests.fixtures.llm_pool import initial_change, pool_db  # noqa: F401


@pytest.mark.skipif(
    os.getenv("LLM_POOL_LOCAL_DOCKER") != "1",
    reason="explicit local Docker opt-in required",
)
def test_real_delete_before_stop_receipt_releases_quota(request, config, run_spec):
    db = request.getfixturevalue("pool_db")
    data = config.model_dump()
    data.update(
        runtime_kind="docker",
        docker={},
        approval_profiles={},
        namespace="quota-test",
        deployment_id="quota-test-" + uuid4().hex[:8],
    )
    data["runtime_profiles"] = {
        "local": {
            "backend": "docker",
            "image": os.getenv("LLM_POOL_DOCKER_IMAGE", "dast-worker:local"),
            "network_mode": "none",
            "options": {"entrypoint": []},
        }
    }
    for worker in data["worker_profiles"].values():
        worker["runtime_profiles"] = ["local"]
    cfg = DispatcherConfig.model_validate(data)
    service = RunService(db, cfg)
    service.pool.registry.apply(initial_change())
    spec = run_spec.model_copy(
        update={
            "approval_profile": None,
            "runtime": run_spec.runtime.model_copy(
                update={
                    "kind": RuntimeKind.DOCKER,
                    "profile": "local",
                    "environment_key": uuid4().hex,
                    "workspace": None,
                }
            ),
        }
    )
    service.create(spec, client_id="cyber-agent")
    claimed = service.claim_next("test-replica")
    assert claimed
    runtime = DockerRuntime(db, cfg)
    environment = None
    process = None
    try:
        environment = runtime.ensure("cyber-agent", spec.runtime)
        controller = PoolProcessController(runtime)
        ref = controller.prepare(environment)
        assert ref["backend_identity"]["daemon_id"] == runtime.client.info()["ID"]
        assert service.pool.mark_process(claimed, environment.id, ref)
        process = PoolProcess(
            controller,
            environment,
            ref,
            command=["python3", "-c", "import time; time.sleep(60)"],
            env={},
            cwd="/",
            timeout_seconds=None,
            idle_timeout_seconds=None,
        )
        process.start()
        service.cancel(
            claimed.run_id,
            "cyber-agent",
            "simulate cleanup race",
            environment_action="destroy",
        )
        runtime.destroy(environment)
        # Restarted executor has no in-memory process object or receipt.
        restarted = RunExecutor(RunService(db, cfg), cfg, runtime)
        assert restarted.confirm_lease_stop(claimed.run_id, claimed.attempt)
        lease = service.pool.lease(claimed.run_id, claimed.attempt)
        assert lease["state"] == "released"
        assert lease["process_ref"]["receipt"]["proof"] == "container_deleted"
        assert not restarted.confirm_lease_stop(claimed.run_id, claimed.attempt)
    finally:
        if environment:
            runtime.destroy(environment)
        if process:
            process.native.finish(timeout=5)
        runtime.close()
