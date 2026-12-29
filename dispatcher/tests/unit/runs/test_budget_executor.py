import json

import pytest
from dispatcher_contracts import AgentBudget, BudgetUsage, ExecutionPolicy, RunStatus
from sqlalchemy import select
from test_executor import FakeRuntime

from agent_dispatcher.persistence import agent_run_attempts
from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.rows import DispatcherStateError
from agent_dispatcher.runs.service import RunService


class YieldRuntime(FakeRuntime):
    def __init__(self, *, corrupt=False, record_result=False):
        super().__init__(record_result=record_result)
        self.corrupt = corrupt

    def start_process(self, environment, **kwargs):
        process = super().start_process(environment, **kwargs)
        env = kwargs["env"]
        if "AGENT_DISPATCHER_BUDGET_PATH" in env:
            self.files[env["AGENT_DISPATCHER_BUDGET_PATH"]] = json.dumps(
                {
                    "run_id": env["AGENT_DISPATCHER_RUN_ID"],
                    "attempt": int(env["AGENT_DISPATCHER_ATTEMPT"]),
                    "nonce": "stale"
                    if self.corrupt
                    else env["AGENT_DISPATCHER_EXECUTION_NONCE"],
                    "usage": {
                        "limits": json.loads(env["AGENT_DISPATCHER_AGENT_BUDGET"]),
                        "turns_completed": 2,
                        "elapsed_seconds": 10,
                        "yield_reason": "max_turns",
                        "settlement": False,
                    },
                }
            )
        return process


def prepare(database, config, run_spec):
    spec = run_spec.model_copy(
        update={"execution": ExecutionPolicy(agent_budget=AgentBudget(max_turns=2))}
    )
    service = RunService(database, config)
    service.create(spec, client_id="cyber-agent")
    return service, service.claim_next("replica-a")


def test_budget_yield_is_not_missing_result_or_retry(database, config, run_spec):
    service, claim = prepare(database, config, run_spec)
    runtime = YieldRuntime()
    assert RunExecutor(service, config, runtime).execute(claim) == "yielded"
    run = service.get(claim.run_id)
    assert run.status == RunStatus.YIELDED
    assert run.budget.turns_completed == 2
    assert run.attempts[0].budget.yield_reason == "max_turns"
    assert run.attempts[0].error_code is None
    assert service.claim_next("replica-b") is None
    assert runtime.files  # No environment destruction.


def test_stale_budget_marker_cannot_yield_a_new_attempt(database, config, run_spec):
    service, claim = prepare(database, config, run_spec)
    assert (
        RunExecutor(service, config, YieldRuntime(corrupt=True)).execute(claim)
        != "yielded"
    )
    assert service.get(claim.run_id).attempts[0].error_code == "executor_error"


def test_durable_result_wins_and_budget_is_still_observable(database, config, run_spec):
    service, claim = prepare(database, config, run_spec)
    assert (
        RunExecutor(service, config, YieldRuntime(record_result=True)).execute(claim)
        == "result_pending_ack"
    )
    assert service.get(claim.run_id).budget.yield_reason is None


def test_cancel_revokes_yield_and_stats_cannot_be_rewound(database, config, run_spec):
    service, claim = prepare(database, config, run_spec)
    usage = BudgetUsage(
        limits=claim.spec.execution.agent_budget,
        turns_completed=2,
        elapsed_seconds=10,
        yield_reason="max_turns",
    )
    service.record_budget(claim, usage)
    service.record_budget(claim, usage.model_copy(update={"turns_completed": 1}))
    with database.connection() as conn:
        saved = json.loads(
            conn.execute(select(agent_run_attempts.c.budget_json)).scalar_one()
        )
    assert saved["turns_completed"] == 2
    service.cancel(claim.run_id, "cyber-agent", "user paused", "retain")
    with pytest.raises(DispatcherStateError):
        service.yield_attempt(claim, usage)
    assert service.get(claim.run_id).status == RunStatus.CANCELLED


@pytest.mark.parametrize("wait_source", ["approval", "human"])
def test_host_watchdog_subtracts_authoritative_wait(
    database, config, run_spec, monkeypatch, wait_source
):
    from agent_dispatcher.runs import executor as executor_module

    spec = run_spec.model_copy(
        update={"execution": ExecutionPolicy(agent_budget=AgentBudget(max_seconds=180))}
    )
    service = RunService(database, config)
    service.create(spec, client_id="cyber-agent")
    claim = service.claim_next("budget-test")
    runtime = FakeRuntime()
    executor = RunExecutor(service, config, runtime)
    original = executor._wait_process
    clock = [0.0]
    observed = []
    monkeypatch.setattr(executor_module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        service, "_approval_wait_intervals",
        lambda run_id, attempt: [(0.0, 300.0)] if wait_source == "approval" else [],
    )
    monkeypatch.setattr(
        service.human_waits, "intervals",
        lambda run_id, attempt: [(0.0, 300.0)] if wait_source == "human" else [],
    )

    def wait(*args, **kwargs):
        if kwargs.get("on_output"):
            kwargs["on_output"](
                json.dumps(
                    {
                        "type": "dispatcher_budget",
                        "state": "started",
                        "usage": {
                            "limits": {"max_seconds": 180, "max_turns": None},
                            "turns_completed": 0,
                            "elapsed_seconds": 0,
                            "yield_reason": None,
                            "settlement": False,
                        },
                    }
                )
                + "\n",
                "",
            )
            clock[0] = 400
            observed.append(kwargs["should_stop"]())
            clock[0] = 486
            observed.append(kwargs["should_stop"]())
            clock[0] = 0
        return original(*args, **kwargs)

    monkeypatch.setattr(executor, "_wait_process", wait)
    executor.execute(claim)
    assert observed == [None, "Agent time budget cleanup exceeded 5 seconds"]
