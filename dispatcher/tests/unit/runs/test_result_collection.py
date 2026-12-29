"""Completed results survive read-channel failures without another model run."""

import json
from dataclasses import replace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import AgentBudget
from sqlalchemy import select

from agent_dispatcher.persistence.tables import agent_runs
from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runs.service import RunService
from tests.fixtures.executor import FakeRuntime


class ReadFailureRuntime(FakeRuntime):
    def __init__(self, failures=0, *, budget_failure=False):
        super().__init__()
        self.failures = failures
        self.result_reads = 0
        self.budget_failure = budget_failure

    def read_text(self, environment, path):
        if path.endswith('/result.json'):
            self.result_reads += 1
            if self.failures:
                self.failures -= 1
                raise RuntimeError('Invalid input ConnectionInputs.RECV_WINDOW_UPDATE in state ConnectionState.CLOSED')
        if self.budget_failure and path.endswith('/budget.json'):
            raise RuntimeError('temporary budget read transport failure')
        return super().read_text(environment, path)


def setup_run(database, config, run_spec, monkeypatch):
    monkeypatch.setattr('agent_dispatcher.runs.executor.time.sleep', lambda _: None)
    execution = run_spec.execution.model_copy(update={
        'retry': run_spec.execution.retry.model_copy(update={'retry_backoff_seconds': 0})
    })
    service = RunService(database, config)
    service.create(run_spec.model_copy(update={'execution': execution}), client_id='cyber-agent')
    return service, service.claim_next('replica')


def stored_result(database, run_id):
    with database.connection() as conn:
        value = conn.execute(select(agent_runs.c.result_json).where(agent_runs.c.id == run_id)).scalar_one()
    return json.loads(value) if value else None


def claim_retry(service):
    # A full scan resets the fairness cursor before revisiting the same Run.
    return service.claim_next('replica') or service.claim_next('replica')


def test_result_read_retries_do_not_reexecute_model(database, config, run_spec, monkeypatch):
    service, claimed = setup_run(database, config, run_spec, monkeypatch)
    runtime = ReadFailureRuntime(failures=2)
    assert RunExecutor(service, config, runtime).execute(claimed) == 'result_pending_ack'
    assert runtime.result_reads == 3
    assert runtime.process_count == 2  # Healthcheck and exactly one Agent execution.
    assert stored_result(database, claimed.run_id)['tool_name'] == 'submit_result'


def test_valid_result_wins_over_unavailable_budget_file(database, config, run_spec, monkeypatch):
    run_spec = run_spec.model_copy(update={'execution': run_spec.execution.model_copy(
        update={'agent_budget': AgentBudget(max_seconds=120, max_turns=10)}
    )})
    service, claimed = setup_run(database, config, run_spec, monkeypatch)
    runtime = ReadFailureRuntime(budget_failure=True)
    assert RunExecutor(service, config, runtime).execute(claimed) == 'result_pending_ack'
    assert runtime.process_count == 2


def test_next_attempt_collects_previous_result_with_exit_proof(database, config, run_spec, monkeypatch):
    service, first = setup_run(database, config, run_spec, monkeypatch)
    runtime = ReadFailureRuntime(failures=3)
    executor = RunExecutor(service, config, runtime)
    assert executor.execute(first) == 'retry_wait'
    assert service.get(first.run_id).attempts[0].error_code == 'result_collection_failed'
    previous_path = RunPaths.for_attempt(first.run_id, 1).result
    assert json.loads(runtime.files[previous_path])['tool_name'] == 'submit_result'
    second = claim_retry(service)
    assert second and second.attempt == 2
    before = runtime.process_count
    assert executor.execute(second) == 'result_pending_ack'
    assert runtime.process_count == before  # Neither healthcheck nor model was restarted.
    assert stored_result(database, first.run_id)['tool_name'] == 'submit_result'


def test_transport_failure_after_local_acceptance_recovers_without_replaying_model(database, config, run_spec, monkeypatch):
    service, first = setup_run(database, config, run_spec, monkeypatch)
    runtime = FakeRuntime()
    original_start = runtime.start_process

    def start(*args, **kwargs):
        process = original_start(*args, **kwargs)
        if 'AGENT_DISPATCHER_RESULT_PATH' in kwargs['env']:
            original_finish = process.finish

            def lost_response(timeout=None):
                original_finish(timeout)  # The result is already durable in the sandbox.
                raise RuntimeError('Invalid input ConnectionInputs.RECV_WINDOW_UPDATE in state ConnectionState.CLOSED')

            process.finish = lost_response
        return process

    monkeypatch.setattr(runtime, 'start_process', start)
    executor = RunExecutor(service, config, runtime)
    assert executor.execute(first) == 'retry_wait'
    assert service.get(first.run_id).attempts[0].error_code == 'executor_error'
    second = claim_retry(service)
    count = runtime.process_count
    assert executor.execute(second) == 'result_pending_ack'
    assert runtime.process_count == count
    assert stored_result(database, first.run_id)['tool_name'] == 'submit_result'


@pytest.mark.parametrize('bad_state', ['unconfirmed_exit', 'other_environment', 'rejected_result'])
def test_recovery_does_not_trust_wrong_or_unconfirmed_attempt(database, config, run_spec, monkeypatch, bad_state):
    service, first = setup_run(database, config, run_spec, monkeypatch)
    runtime = ReadFailureRuntime(failures=3)
    executor = RunExecutor(service, config, runtime)
    assert executor.execute(first) == 'retry_wait'
    second = claim_retry(service)
    assert second is not None
    environment = runtime.handle('env-1')
    if bad_state == 'unconfirmed_exit':
        lease = service.pool.lease(first.run_id, 1)
        lease['process_ref']['receipt'] = None
        monkeypatch.setattr(service.pool, 'lease', Mock(return_value=lease))
    elif bad_state == 'other_environment':
        environment = replace(environment, id='another-environment')
    else:
        run = service.get(first.run_id)
        run.attempts[0].error_code = 'callback_rejected'
        monkeypatch.setattr(service, 'get', Mock(return_value=run))
    from agent_dispatcher.runs.cancellation import RunCancellation
    assert not executor._recover_completed_result(second, environment, RunCancellation())


def test_recovered_result_still_requires_the_frozen_schema(database, config, run_spec, monkeypatch):
    service, first = setup_run(database, config, run_spec, monkeypatch)
    runtime = ReadFailureRuntime(failures=3)
    executor = RunExecutor(service, config, runtime)
    assert executor.execute(first) == 'retry_wait'
    runtime.files[RunPaths.for_attempt(first.run_id, 1).result] = json.dumps(
        {'tool_name': 'submit_result', 'arguments': {'not_allowed': True}}
    )
    second = claim_retry(service)
    before = runtime.process_count
    assert executor.execute(second) != 'result_pending_ack'
    assert runtime.process_count == before
    assert stored_result(database, first.run_id) is None
