"""Disposable local Docker transport + real executor; never calls an LLM."""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from dispatcher_contracts import RuntimeKind

from agent_dispatcher.agents.base import PreparedWorker
from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.docker.runtime import DockerRuntime
from tests.fixtures.llm_pool import (
    claim,
    initial_change,
    occupancy,
    pool_config,
)
from tests.fixtures.llm_pool import (
    pool_db as disposable_pool_db,
)

pool_db = disposable_pool_db


@pytest.fixture(autouse=True)
def require_local_docker():
    assert os.environ.get("LLM_POOL_LOCAL_DOCKER") == "1", (
        "use check-llm-pool.sh docker-executor"
    )


IMAGE = os.environ.get("LLM_POOL_DOCKER_IMAGE", "dast-worker:local")


def test_independent_branch_environments_do_not_share_absolute_paths(
    pool_db, config, run_spec
):
    from uuid import uuid4

    data = pool_config(config).model_dump()
    data.update(
        runtime_kind="docker",
        docker={"base_url": "unix:///var/run/docker.sock"},
        approval_profiles={},
    )
    data["runtime_profiles"] = {
        "local": {
            "backend": "docker",
            "image": IMAGE,
            "network_mode": "none",
            "options": {"entrypoint": []},
        }
    }
    for profile in data["worker_profiles"].values():
        profile["runtime_profiles"] = ["local"]
    runtime = DockerRuntime(pool_db, DispatcherConfig.model_validate(data))
    environments = []
    identity = uuid4().hex
    try:
        for index in range(2):
            spec = run_spec.runtime.model_copy(
                update={
                    "kind": RuntimeKind.DOCKER,
                    "profile": "local",
                    "environment_key": f"branch-test/{identity}/{index}",
                    "workspace": None,
                }
            )
            environment = runtime.ensure("cyber-agent", spec)
            environments.append(environment)
            runtime.write_text(
                environment, "/home/user/shared-name.txt", f"branch-{index}"
            )
        assert environments[0].external_id != environments[1].external_id
        for index, environment in enumerate(environments):
            assert (
                runtime.read_text(environment, "/home/user/shared-name.txt")
                == f"branch-{index}"
            )
    finally:
        for environment in environments:
            runtime.destroy(environment)
        runtime.close()


class LocalPi(PiDriver):
    def healthcheck(self, profile):
        return [
            "python3",
            "-c",
            "import os,hashlib,pathlib; assert os.environ['PI_MODEL']=='model-a'; pathlib.Path('/tmp/health-key').write_text(hashlib.sha256(os.environ['PI_API_KEY'].encode()).hexdigest())",
        ]

    def prepare_execute(self, profile, paths, *, run_id, session_id, session_file=None):
        code = (
            "import os,time,json,hashlib; from pathlib import Path; "
            "assert os.environ['PI_MODEL']=='model-a'; "
            "assert Path('/tmp/health-key').read_text()==hashlib.sha256(os.environ['PI_API_KEY'].encode()).hexdigest(); "
            f"Path({paths.result!r}).write_text(json.dumps({{'tool_name':'submit_result','arguments':{{'fact':'local-only'}}}})); "
            f"print(Path({session_file!r}).read_text().splitlines()[0],flush=True); time.sleep(2); "
            "\nif os.fork()==0:\n os.setsid()\n time.sleep(60)\n"
        )
        return PreparedWorker(
            command=["python3", "-c", code],
            env={
                **profile.env,
                "HOME": paths.home,
                "PI_CODING_AGENT_DIR": f"{paths.home}/.pi/agent",
            },
            session_id=session_id,
        )


class SilentLocalPi(LocalPi):
    def prepare_execute(self, profile, paths, *, run_id, session_id, session_file=None):
        code = f"import os,json; from pathlib import Path; p={session_file!r}; i=json.loads(Path(p).read_text().splitlines()[0])['id']; os.execvp('node',['node','/tmp/pi-session-fixture.mjs',p,i,'append-silent'])"
        return PreparedWorker(
            command=["python3", "-c", code],
            env={
                **profile.env,
                "HOME": paths.home,
                "PI_CODING_AGENT_DIR": f"{paths.home}/.pi/agent",
            },
            session_id=session_id,
        )






@pytest.mark.parametrize("lost_first_event", [False, True])
def test_real_docker_executor_health_and_worker_share_key_stop_descendants(
    pool_db, config, run_spec, monkeypatch, lost_first_event
):
    data = pool_config(config).model_dump()
    data.update(
        runtime_kind="docker",
        docker={"base_url": "unix:///var/run/docker.sock"},
        approval_profiles={},
    )
    data["runtime_profiles"] = {
        "local": {"backend": "docker", "image": IMAGE, "options": {"entrypoint": []}}
    }
    for profile in data["worker_profiles"].values():
        profile["runtime_profiles"] = ["local"]
    config = DispatcherConfig.model_validate(data)
    spec = run_spec.model_copy(
        update={
            "approval_profile": None,
            "runtime": run_spec.runtime.model_copy(
                update={
                    "kind": RuntimeKind.DOCKER,
                    "profile": "local",
                    "environment_key": f"pool-local-{os.getpid()}",
                }
            ),
        }
    )
    service = RunService(pool_db, config)
    service.pool.registry.apply(initial_change())
    service.create(spec, client_id="cyber-agent")
    claimed = claim(service)
    runtime = DockerRuntime(pool_db, config)
    monkeypatch.setattr(
        "agent_dispatcher.runs.executor.driver_for", lambda _: LocalPi()
    )
    try:
        from agent_dispatcher.runs.paths import RunPaths

        if lost_first_event:
            from pathlib import Path

            from sqlalchemy import update

            from agent_dispatcher.persistence import agent_runs, utcnow

            environment = runtime.ensure(claimed.client_id, claimed.spec.runtime)
            runtime.write_text(
                environment,
                "/tmp/pi-session-fixture.mjs",
                (
                    Path(__file__).parents[1] / "fixtures/pi-session-fixture.mjs"
                ).read_text(),
            )
            monkeypatch.setattr(
                "agent_dispatcher.runs.executor.driver_for", lambda _: SilentLocalPi()
            )
            assert (
                RunExecutor(service, config, runtime).execute(claimed) == "retry_wait"
            )
            assert service.get(claimed.run_id).attempts[0].session_id is None
            session_ref = service.pool.bind_session_environment(
                claimed.run_id, environment
            )
            assert (
                len(runtime.read_text(environment, session_ref["path"]).splitlines())
                == 2
            )
            assert sum(occupancy(pool_db).values()) == 0
            with pool_db.transaction() as conn:
                conn.execute(
                    update(agent_runs)
                    .where(agent_runs.c.id == claimed.run_id)
                    .values(next_attempt_at=utcnow())
                )
            claimed = claim(RunService(pool_db, config), "restarted-replica")
            assert claimed.attempt == 2
            monkeypatch.setattr(
                "agent_dispatcher.runs.executor.driver_for", lambda _: LocalPi()
            )
        with ThreadPoolExecutor(max_workers=1) as workers:
            future = workers.submit(
                RunExecutor(service, config, runtime).execute, claimed
            )
            observed_live_result = False
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not future.done():
                attempt = service.get(claimed.run_id).attempts[-1]
                if attempt.environment_id:
                    raw = runtime.read_text(
                        runtime.handle(attempt.environment_id),
                        RunPaths.for_attempt(claimed.run_id, claimed.attempt).result,
                    )
                    if raw:
                        assert sum(occupancy(pool_db).values()) == 1
                        assert not service.pending_callbacks()
                        observed_live_result = True
                        break
                time.sleep(0.1)
            outcome = future.result(timeout=30)
            assert observed_live_result
        assert outcome == "result_pending_ack", service.get(claimed.run_id).attempts
        assert sum(occupancy(pool_db).values()) == 0
        lease = service.pool.lease(claimed.run_id, claimed.attempt)
        assert lease["state"] == "released"
        ref = lease["process_ref"]
        assert isinstance(ref, dict)
        assert (
            ref["exec_id"]
            and ref["identity"]["starttime"]
        )
        assert ref["receipt"]["proof"] == "reaped_all"
        assert (
            service.get(claimed.run_id).attempts[-1].session_id
            == json.loads(
                runtime.read_text(
                    runtime.handle(lease["environment_id"]),
                    service.pool.bind_session_environment(
                        claimed.run_id, runtime.handle(lease["environment_id"])
                    )["path"],
                ).splitlines()[0]
            )["id"]
        )
        assert service.pending_callbacks()
        if lost_first_event:
            assert (
                len(runtime.read_text(environment, session_ref["path"]).splitlines())
                == 2
            )
    finally:
        for attempt in service.get(claimed.run_id).attempts:
            if attempt.environment_id:
                runtime.destroy(runtime.handle(attempt.environment_id))
        runtime.close()
