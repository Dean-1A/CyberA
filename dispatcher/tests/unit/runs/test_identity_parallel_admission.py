"""A browser Step and identity-only Steps of one project are admitted together."""

from dispatcher_contracts.models import IdentitySessions

from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.runs.service import RunService

PROJECT = "proj_" + "a" * 32


def browser_service_config(config):
    data = config.model_dump()
    data["runtime_profiles"]["dast-local"]["env"] = {"CYBER_AGENT_BROWSER_SERVICE": "1"}
    data["runtime_profiles"]["dast-local"]["options"] = {"browser_state_volume": True}
    data["runtime_profiles"]["plain"] = {"backend": "docker", "image": "unused"}
    data["worker_profiles"]["pi-primary"]["runtime_profiles"].append("plain")
    data["gateway_identity_token"] = "gateway-identity-fixture-token-0123456789"  # identities need gateway injection
    return DispatcherConfig.model_validate(data)


def execute(run_spec, name, *, access, identity, profile="dast-local"):
    return run_spec.model_copy(update={
        "run_id": f"{PROJECT}/g001/execute/{name}",
        "approval_profile": None,
        "correlation": run_spec.correlation.model_copy(
            update={"project_id": PROJECT, "task_kind": "execute", "work_item_id": name}),
        "runtime": run_spec.runtime.model_copy(
            update={"profile": profile, "environment_key": f"cyber-agent/{PROJECT}"}),
        "execution": run_spec.execution.model_copy(update={
            "browser_access": access,
            "identity_sessions": IdentitySessions(site="https://fixture.test", accounts=["A", "B"])
            if identity else None,
        }),
    })


def test_browser_step_and_two_identity_steps_are_claimed_concurrently(database, config, run_spec):
    config = browser_service_config(config)
    service = RunService(database, config)
    specs = [
        execute(run_spec, "browser", access="project", identity=True),
        execute(run_spec, "http-a", access="none", identity=True),
        execute(run_spec, "http-b", access="none", identity=True),
    ]
    for spec in specs:
        service.create(spec, client_id="cyber-agent")
    claimed = [service.claim_next("single-process") for _ in specs]
    assert sorted(run.run_id for run in claimed if run) == sorted(spec.run_id for spec in specs)
    tokens = {run.run_id: run.tool_token for run in claimed}
    assert all(tokens.values())  # each identity Run gets its own worker capability


def test_non_browser_service_runtime_admits_steps_without_identity_only(database, config, run_spec):
    config = browser_service_config(config)
    service = RunService(database, config)
    plain = execute(run_spec, "plain", access="none", identity=False, profile="plain")
    service.create(plain, client_id="cyber-agent")
    assert service.claim_next("single-process").run_id == plain.run_id
