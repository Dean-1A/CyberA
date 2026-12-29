from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from dispatcher_contracts import PromptSpec, RunStatus

from agent_dispatcher.agents import driver_for
from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runs.rows import DispatcherStateError
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes import ProcessResult
from agent_dispatcher.runtimes.pool_process import LAUNCHER
from tests.fixtures.executor import FakeProcess, FakeRuntime, StreamingProcess


def test_silently_killed_probe_records_structured_fault(database, config, run_spec) -> None:
    class KilledProbe(FakeRuntime):
        def start_process(self, environment, *, command, env, cwd,
                          timeout_seconds, idle_timeout_seconds):
            if (
                len(command) > 5
                and command[1] == LAUNCHER
                and command[2] == "launch"
                and json.loads(command[-1])[:2] == ["python3", "-c"]
            ):
                # Probe killed before reporting: nonzero rc, no stdout, no stderr.
                self.files[command[3] + "/stopped"] = json.dumps(
                    {
                        "state": "stopped",
                        "nonce": command[4],
                        "environment": command[5],
                        "proof": "reaped_all",
                        "pid": 123,
                        "starttime": "100",
                        "boot_id": "fake-boot",
                        "returncode": -9,
                    }
                )
                self.process_count += 1
                return FakeProcess(ProcessResult(0, "", ""))
            return super().start_process(
                environment, command=command, env=env, cwd=cwd,
                timeout_seconds=timeout_seconds,
                idle_timeout_seconds=idle_timeout_seconds,
            )

    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    assert claimed is not None

    outcome = RunExecutor(service, config, KilledProbe()).execute(claimed)

    assert outcome == "retry_wait"
    attempt = service.get(claimed.run_id).attempts[0]
    assert attempt.error_code == "model_unknown"
    fault = json.loads(attempt.error_detail)
    assert fault["source"] == "healthcheck"
    assert fault["message"] == "healthcheck produced no output (timeout kill or OOM)"


def test_pi_driver_launch_uses_built_in_mcp(config, database, run_spec) -> None:
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    profile = service.pool.profile(service.claim_next("test"))
    paths = RunPaths.for_attempt("run-test", 1)
    prepared = driver_for("pi").prepare_execute(
        profile, paths, run_id="run-test", session_id=None
    )
    command = prepared.command[-1]
    assert " --no-approve " in command and " --approve " not in command
    assert "--mcp-config" not in command
    # The allowlist expands at launch from the final Run environment.
    assert '${AGENT_DISPATCHER_PI_TOOLS:+--tools "$AGENT_DISPATCHER_PI_TOOLS"} < ' in command
    assert ' -- "$(cat' not in command
    assert prepared.env["AGENT_DISPATCHER_MCP_CONFIG"] == paths.mcp


def test_pi_driver_overrides_shared_agent_directory(database, config, run_spec):
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("single-process")
    profile = service.pool.profile(claimed).model_copy(
        update={
            "env": {
                **service.pool.profile(claimed).env,
                "PI_CODING_AGENT_DIR": "/root/.pi/agent",
            }
        }
    )
    paths = RunPaths.for_attempt("isolated-run", 1)
    prepared = driver_for("pi").prepare_execute(
        profile, paths, run_id="isolated-run", session_id=None
    )
    assert prepared.env["PI_CODING_AGENT_DIR"] == f"{paths.home}/.pi/agent"
    assert "--no-context-files" not in prepared.command[-1]


@pytest.mark.parametrize("instructions", [None, "# 场景规则\n保存可复核的复现证据"])
def test_executor_materializes_global_instructions_separately(
    database, config, run_spec, instructions, tmp_path
):
    skill = tmp_path / "fixture-source-lookup"
    skill.mkdir()
    skill_text = "---\nname: fixture-source-lookup\ndescription: Query test source\n---\nUse the runtime token.\n"
    (skill / "SKILL.md").write_text(skill_text)
    config.runtime_profiles[run_spec.runtime.profile].skills = [str(skill)]
    run_spec = run_spec.model_copy(
        update={
            "prompt": PromptSpec(text="stage-only", agents_md=instructions),
        }
    )
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    runtime = FakeRuntime()
    claimed = service.claim_next("replica-a")
    assert (
        RunExecutor(service, config, runtime).execute(claimed) == "result_pending_ack"
    )
    paths = RunPaths.for_attempt(run_spec.run_id, 1)
    agent_dir = runtime.process_envs[-1]["PI_CODING_AGENT_DIR"]
    assert agent_dir == f"{paths.home}/.pi/agent"
    assert runtime.files[f"{agent_dir}/AGENTS.md"] == (instructions or "")
    assert (
        runtime.files[f"{agent_dir}/skills/fixture-source-lookup/SKILL.md"] == skill_text
    )
    assert runtime.files[paths.prompt] == "stage-only"


@pytest.fixture
def fast_provisioning_timer(monkeypatch):
    from threading import Event

    from agent_dispatcher.runs import executor as executor_module

    class FastEvent(Event):
        def __init__(self):
            super().__init__()
            self.polls = 0

        def wait(self, timeout=None):
            self.polls += 1
            # Two renewals simulate preparation exceeding the original lease.
            # Then wait for shutdown to avoid racing the shared SQLite connection.
            return super().wait(0.01 if self.polls <= 2 else None)

    monkeypatch.setattr(executor_module, "Event", FastEvent, raising=False)


@pytest.mark.parametrize("slow_phase", ["ensure", "materialize"])
def test_provisioning_renews_lease_without_starting_agent_budget(
    database, config, run_spec, monkeypatch, slow_phase, fast_provisioning_timer
):
    from datetime import timedelta
    from threading import Event, current_thread

    from dispatcher_contracts import AgentBudget, AttemptStatus, ExecutionPolicy

    from agent_dispatcher.runs import service as service_module

    spec = run_spec.model_copy(
        update={"execution": ExecutionPolicy(
            lease_seconds=15, agent_budget=AgentBudget(max_seconds=1)
        )}
    )
    service = RunService(database, config)
    service.create(spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    runtime = FakeRuntime()
    executor = RunExecutor(service, config, runtime)
    clock = [service_module.utcnow()]
    initial_time = clock[0]
    monkeypatch.setattr(service_module, "utcnow", lambda: clock[0])
    renewed = Event()
    renewals = []
    original_heartbeat = service.heartbeat

    def heartbeat(*args, **kwargs):
        if current_thread().name.startswith("provisioning-lease:"):
            clock[0] += timedelta(seconds=10)
            original_heartbeat(*args, **kwargs)
            renewals.append(current_thread())
            if len(renewals) == 2:
                renewed.set()
        else:
            original_heartbeat(*args, **kwargs)

    monkeypatch.setattr(service, "heartbeat", heartbeat)
    original = getattr(runtime, "ensure") if slow_phase == "ensure" else executor._materialize

    def slow_prepare(*args, **kwargs):
        assert renewed.wait(5), "preparation did not renew its lease"
        assert clock[0] - initial_time > timedelta(seconds=spec.execution.lease_seconds)
        assert service.expire_leases() == 0
        attempt = service.get(claimed.run_id).attempts[0]
        assert attempt.status is AttemptStatus.PROVISIONING
        assert attempt.started_at is None
        assert attempt.budget is None
        assert runtime.process_count == 0
        return original(*args, **kwargs)

    if slow_phase == "ensure":
        monkeypatch.setattr(runtime, "ensure", slow_prepare)
    else:
        monkeypatch.setattr(executor, "_materialize", slow_prepare)
    assert executor.execute(claimed) == "result_pending_ack"
    assert runtime.process_count == 2
    assert len(renewals) == 2
    assert all(not thread.is_alive() for thread in renewals)


def test_provisioning_lease_loss_does_not_launch_worker(
    database, config, run_spec, monkeypatch, fast_provisioning_timer
):
    from threading import Event, current_thread

    from dispatcher_contracts import ExecutionPolicy

    from agent_dispatcher.runs.cancellation import RunCancellation

    spec = run_spec.model_copy(update={"execution": ExecutionPolicy(lease_seconds=15)})
    service = RunService(database, config)
    service.create(spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    runtime = FakeRuntime()
    cancellation = RunCancellation()
    lost = Event()
    original_heartbeat = service.heartbeat
    original_cancel = cancellation.cancel
    threads = []

    def heartbeat(*args, **kwargs):
        if current_thread().name.startswith("provisioning-lease:"):
            threads.append(current_thread())
            raise DispatcherStateError("lease revoked")
        return original_heartbeat(*args, **kwargs)

    def cancel(reason):
        changed = original_cancel(reason)
        lost.set()
        return changed

    original_ensure = runtime.ensure

    def ensure(*args):
        assert lost.wait(5), "preparation did not notice lease loss"
        return original_ensure(*args)

    monkeypatch.setattr(service, "heartbeat", heartbeat)
    monkeypatch.setattr(cancellation, "cancel", cancel)
    monkeypatch.setattr(runtime, "ensure", ensure)
    assert RunExecutor(service, config, runtime).execute(claimed, cancellation) == "cancelled"
    assert cancellation.reason == "run lease lost: lease revoked"
    assert runtime.process_count == 0
    assert all(not thread.is_alive() for thread in threads)


def test_provisioning_exception_stops_heartbeat(database, config, run_spec, monkeypatch):
    from threading import Thread

    from agent_dispatcher.runs import executor as executor_module

    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    runtime = FakeRuntime()
    threads = []

    def thread(**kwargs):
        instance = Thread(**kwargs)
        threads.append(instance)
        return instance

    def ensure(*args):
        raise RuntimeError("preparation failed")

    monkeypatch.setattr(executor_module, "Thread", thread)
    monkeypatch.setattr(runtime, "ensure", ensure)
    assert RunExecutor(service, config, runtime).execute(claimed) == "retry_wait"
    assert len(threads) == 1
    assert not threads[0].is_alive()
    assert runtime.process_count == 0


def test_generic_executor_records_result_without_domain_imports(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    assert claimed is not None
    runtime = FakeRuntime()
    outcome = RunExecutor(service, config, runtime).execute(claimed)
    assert outcome == "result_pending_ack"
    persisted = service.get(run.id)
    assert persisted.status is RunStatus.RESULT_PENDING_ACK
    assert persisted.attempts[0].environment_id == "env-1"
    assert persisted.worker_profile == "pi-primary"
    assert persisted.model == "model-a"
    assert persisted.usage.input_tokens == 100
    assert persisted.usage.output_tokens == 20
    assert persisted.usage.cache_read_tokens == 400
    assert persisted.usage.cache_hit_rate == 0.8
    events = service.events(run.id, "cyber-agent")
    assert events[0]["model"] == "model-a"
    assert events[0]["agent_id"] == "pi:root"
    assert events[0]["usage"]["input_tokens"] == 100
    assert runtime.process_count == 2
    assert runtime.process_envs[1]["AGENT_DISPATCHER_APPROVAL_TOKEN"]
    mcp_path = next(path for path in runtime.files if path.endswith("/mcp.json"))
    mcp = json.loads(runtime.files[mcp_path])
    assert mcp["mcpServers"]["agent_dispatcher"]["exposure"] == "direct"
    assert json.loads(runtime.process_envs[1]["AGENT_DISPATCHER_PI_RESULT_TOOLS"]) == [
        "mcp__agent_dispatcher__" + tool.name for tool in run_spec.result_tools
    ]


def test_executor_persists_events_and_session_before_worker_finishes(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    run, _ = service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    assert claimed is not None
    runtime = FakeRuntime(record_result=False)
    original_start = runtime.start_process

    def start_process(environment, **kwargs):
        if "AGENT_DISPATCHER_RESULT_PATH" not in kwargs["env"]:
            return original_start(environment, **kwargs)
        runtime.process_count += 1
        runtime.process_envs.append(dict(kwargs["env"]))
        runtime.process_cwds.append(kwargs["cwd"])
        result_path = kwargs["env"]["AGENT_DISPATCHER_RESULT_PATH"]
        chunk = (
            "\n".join(
                [
                    json.dumps({"type": "session", "id": runtime.session_id}),
                    json.dumps(
                        {
                            "type": "message_end",
                            "message": {
                                "role": "assistant",
                                "content": [{"type": "text", "text": "working"}],
                                "usage": {
                                    "input": 10,
                                    "output": 2,
                                    "cacheRead": 90,
                                    "cacheWrite": 0,
                                },
                            },
                        }
                    ),
                ]
            )
            + "\n"
        )

        def before_finish() -> None:
            live = service.get(run.id)
            assert live.event_count == 1
            assert live.attempts[0].session_id == runtime.session_id
            command = kwargs["command"]
            runtime.files[command[3] + "/stopped"] = json.dumps(
                {
                    "state": "stopped",
                    "nonce": command[4],
                    "environment": command[5],
                    "proof": "reaped_all",
                    "pid": 123,
                    "starttime": "100",
                    "boot_id": "fake-boot",
                    "returncode": 0,
                }
            )
            runtime.files[result_path] = json.dumps(
                {
                    "tool_name": "submit_result",
                    "arguments": {"fact": "live", "poc_id": "poc-live"},
                }
            )

        return StreamingProcess(chunk, before_finish)

    runtime.start_process = start_process
    outcome = RunExecutor(service, config, runtime).execute(claimed)
    assert outcome == "result_pending_ack"
    assert service.get(run.id).usage.cache_hit_rate == 0.9


def test_chained_resume_keeps_the_original_home_and_work_directory(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    first = service.claim_next("replica-a")
    assert first is not None
    service.bind_attempt(first, environment_id="env-1", session_id="session-chain")
    from tests.fixtures.llm_pool import release_reserved

    release_reserved(service, first)

    parent_id = first.run_id
    for index in range(2):
        run_id = f"proj_001/retry/{index}"
        child_spec = run_spec.model_copy(
            update={
                "run_id": run_id,
                "resume_session_from": parent_id,
                "correlation": run_spec.correlation.model_copy(
                    update={"task_kind": f"retry-{index}"}
                ),
            }
        )
        service.create(child_spec, client_id="cyber-agent")
        child = service.claim_next("replica-a")
        assert child is not None
        if index == 0:
            service.bind_attempt(
                child,
                environment_id="env-1",
                session_id="session-chain",
            )
        release_reserved(service, child)
        parent_id = run_id

    executor = RunExecutor(service, config, FakeRuntime())
    assert executor._prior_session(child) is not None
    assert executor._session_origin(child) == first.run_id


@pytest.mark.skipif(
    not os.getenv("PI_SDK_ENTRY"), reason="set PI_SDK_ENTRY to test installed Pi"
)
def test_native_pi_loads_materialized_rules_and_isolates_runs(
    database, config, run_spec, tmp_path
):
    service = RunService(database, config)
    runtime = FakeRuntime()
    contents = ["# SCENE_RULES", "# DAST_ONLY_RULES"]
    agent_dirs = []
    for index, rules in enumerate(contents):
        spec = run_spec.model_copy(
            update={
                "run_id": f"proj_rules/run-{index}",
                "prompt": PromptSpec(text="stage", agents_md=rules),
            }
        )
        service.create(spec, client_id="cyber-agent")
        claimed = service.claim_next("replica-a")
        assert (
            RunExecutor(service, config, runtime).execute(claimed)
            == "result_pending_ack"
        )
        env = runtime.process_envs[-1]
        agent_dirs.append(env["PI_CODING_AGENT_DIR"])
        for path, content in runtime.files.items():
            if path.endswith("/AGENTS.md"):
                target = tmp_path / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
        cwd = tmp_path / runtime.process_cwds[-1].lstrip("/")
        cwd.mkdir(parents=True)
        result = subprocess.run(
            [
                "node",
                str(
                    Path(__file__).resolve().parents[2]
                    / "fixtures/pi-agent-instructions.mjs"
                ),
            ],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(tmp_path / env["HOME"].lstrip("/")),
                "PI_CODING_AGENT_DIR": str(
                    tmp_path / env["PI_CODING_AGENT_DIR"].lstrip("/")
                ),
                "PI_SDK_ENTRY": os.environ["PI_SDK_ENTRY"],
                "PI_OFFLINE": "1",
            },
        )
        files = json.loads(result.stdout)
        loaded = "\n".join(file["content"] for file in files)
        assert rules in loaded
        assert contents[1 - index] not in loaded
    assert agent_dirs[0] != agent_dirs[1]


@pytest.mark.parametrize("returncode", [-9, 1, 137])
def test_abnormal_exit_is_not_missing_result(database, config, run_spec, returncode):
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica")
    runtime = FakeRuntime(record_result=False, returncode=returncode)
    RunExecutor(service, config, runtime).execute(claimed)
    attempt = service.get(run_spec.run_id).attempts[0]
    assert attempt.error_code == "worker_process_failed"
    assert str(returncode) in attempt.error_detail


def test_valid_result_still_wins_over_nonzero_exit(database, config, run_spec):
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica")
    runtime = FakeRuntime(returncode=1)
    assert (
        RunExecutor(service, config, runtime).execute(claimed) == "result_pending_ack"
    )


def test_missing_result_fails_without_dispatcher_authored_followup(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    assert claimed is not None
    runtime = FakeRuntime(record_result=False)

    outcome = RunExecutor(service, config, runtime).execute(claimed)

    assert outcome == "retry_wait"
    assert runtime.process_count == 2  # healthcheck + one Server-authored prompt
    persisted = service.get(claimed.run_id)
    assert persisted.status is RunStatus.RETRY_WAIT
    assert persisted.attempts[0].error_code == "missing_result"


@pytest.mark.parametrize("child_rules", [None, "child rules"])
def test_executor_resumes_session_in_parent_home(
    database, config, run_spec, child_rules
) -> None:
    run_spec = run_spec.model_copy(
        update={
            "prompt": PromptSpec(text="parent stage", agents_md="parent rules"),
        }
    )
    service = RunService(database, config)
    parent, _ = service.create(run_spec, client_id="cyber-agent")
    claimed = service.claim_next("replica-a")
    assert claimed is not None
    runtime = FakeRuntime()
    parent_home = RunPaths.for_attempt(parent.id, 1).home
    parent_work = RunPaths.for_attempt(parent.id, 1).work
    assert (
        RunExecutor(service, config, runtime).execute(claimed) == "result_pending_ack"
    )
    assert service.get(parent.id).attempts[0].session_id == runtime.session_id

    child_spec = run_spec.model_copy(
        update={
            "run_id": "proj_001/explore_conclude/i001",
            "prompt": PromptSpec(text="child stage", agents_md=child_rules),
            "resume_session_from": parent.id,
            "correlation": run_spec.correlation.model_copy(
                update={"task_kind": "explore_conclude"}
            ),
        }
    )
    service.create(child_spec, client_id="cyber-agent")
    child_claimed = service.claim_next("replica-a")
    assert child_claimed is not None
    assert RunExecutor(service, config, runtime).execute(child_claimed) == (
        "result_pending_ack"
    )
    child = service.get(child_spec.run_id)
    assert child.resumed_from_session is True
    assert child.resume_session_id == runtime.session_id
    assert service.events(child.id, "cyber-agent")[0]["kind"] == "session_resumed"
    worker_env = runtime.process_envs[-1]
    worker_command = runtime.commands[-1][-1]
    assert worker_env["HOME"] == parent_home
    assert worker_env["PI_CODING_AGENT_DIR"] == f"{parent_home}/.pi/agent"
    assert runtime.files[f"{parent_home}/.pi/agent/AGENTS.md"] == (child_rules or "")
    assert runtime.process_cwds[-1] == parent_work
    assert worker_env["AGENT_DISPATCHER_WORK_DIR"] == parent_work
    assert (
        "--session " in worker_command
        and "/.pi/agent/dispatcher/session.jsonl" in worker_command
    )


def test_retried_parent_session_stays_in_first_attempt_home(
    database, config, run_spec
) -> None:
    service = RunService(database, config)
    spec = run_spec.model_copy(
        update={
            "execution": run_spec.execution.model_copy(
                update={
                    "retry": run_spec.execution.retry.model_copy(
                        update={"retry_backoff_seconds": 0}
                    )
                }
            )
        }
    )
    parent, _ = service.create(spec, client_id="cyber-agent")
    first = service.claim_next("replica-a")
    assert first is not None
    service.bind_attempt(first, environment_id="env-1", session_id="session-retry")
    service.fail_attempt(first, error_code="missing_result", detail="retry")
    from tests.fixtures.llm_pool import release_reserved

    release_reserved(service, first)

    from tests.fixtures.llm_pool import claim

    second = claim(service)
    assert second is not None and second.attempt == 2
    executor = RunExecutor(service, config, FakeRuntime())
    # The session HOME and work directory belong to the origin's first attempt.
    assert executor._prior_session(second) is not None
    assert executor._session_origin(second) == parent.id
    service.bind_attempt(
        second,
        environment_id="env-1",
        session_id="sess-from-second-attempt",
    )
    assert service.get(parent.id).resumed_from_session is False
    release_reserved(service, second)

    child_spec = spec.model_copy(
        update={
            "run_id": "proj_001/bootstrap_conclude/i001",
            "resume_session_from": parent.id,
            "correlation": spec.correlation.model_copy(
                update={"task_kind": "bootstrap_conclude"}
            ),
        }
    )
    service.create(child_spec, client_id="cyber-agent")
    child = service.claim_next("replica-a")
    assert child is not None
    assert executor._prior_session(child) is not None
    assert executor._session_origin(child) == parent.id


def test_project_deadline_is_rechecked_after_queue_and_setup(run_spec, monkeypatch):
    from agent_dispatcher.runs import executor
    from agent_dispatcher.runtimes.base import WorkerProcessError

    spec = run_spec.model_copy(deep=True)
    spec.correlation.labels["project_deadline_unix"] = "120"
    monkeypatch.setattr(executor.time, "time", lambda: 110.25)
    assert executor.worker_wall_timeout(spec) == 9
    monkeypatch.setattr(executor.time, "time", lambda: 120)
    with pytest.raises(WorkerProcessError, match="expired"):
        executor.worker_wall_timeout(spec)
