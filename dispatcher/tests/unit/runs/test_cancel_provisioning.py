from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.service import RunService
from tests.fixtures.executor import FakeRuntime


def test_pause_then_delete_upgrades_cleanup_without_reviving_attempt(
    database, config, run_spec
):
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    claim = service.claim_next("worker")
    runtime = FakeRuntime()
    original_ensure = runtime.ensure
    destroyed = []

    def ensure(client, spec):
        environment = original_ensure(client, spec)
        service.cancel(claim.run_id, client, "pause", "stop")
        service.cancel(claim.run_id, client, "delete", "destroy")
        service.cancel(claim.run_id, client, "stale pause replay", "stop")
        return environment

    runtime.ensure = ensure
    runtime.destroy = lambda environment: destroyed.append(environment.id)
    RunExecutor(service, config, runtime).execute(claim)
    run = service.get(claim.run_id)
    assert run.status == "cancelled"
    assert run.attempts[0].status == "cancelled"
    assert run.attempts[0].environment_id == "env-1"
    assert service.cancellation_action(claim.run_id) == "destroy"
    assert destroyed == ["env-1"]
    assert runtime.process_count == 0
