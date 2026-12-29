from unittest.mock import Mock

import pytest
from dispatcher_contracts import RuntimeKind
from fastapi.testclient import TestClient
from sqlalchemy import insert

from agent_dispatcher.api import create_app
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm.capacity import capacity
from agent_dispatcher.persistence import environments, utcnow
from agent_dispatcher.runs.rows import DispatcherStateError
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.base import EnvironmentHandle, ExecutionRuntime
from agent_dispatcher.runtimes.router import RuntimeRouter
from tests.fixtures.llm_pool import occupancy


def two_profile_config(config):
    data = config.model_dump()
    data["docker"] = {}
    data["runtime_profiles"]["dast-docker"] = {"backend": "docker", "image": "unused"}
    data["worker_profiles"]["pi-primary"]["runtime_profiles"].append("dast-docker")
    return DispatcherConfig.model_validate(data)


def test_runtime_profiles_share_one_key_pool(database, config, run_spec):
    config = two_profile_config(config)
    service = RunService(database, config)
    for index in range(8):
        runtime = (
            run_spec.runtime
            if index % 2 == 0
            else run_spec.runtime.model_copy(update={"profile": "dast-docker"})
        )
        service.create(
            run_spec.model_copy(
                update={"run_id": f"mixed/{index}", "runtime": runtime}
            ),
            client_id="cyber-agent",
        )
    claimed = [service.claim_next("single-process") for _ in range(8)]
    claimed = [run for run in claimed if run]
    assert len(claimed) == 5
    assert occupancy(database) == {"key-a": 2, "key-b": 3}
    current = capacity(service.pool, "cyber-agent")
    assert current.key_capacity == 5
    assert current.key_available == 0
    assert {(p.runtime_profile, p.runtime_kind) for p in current.profiles} == {
        ("dast-local", RuntimeKind.DOCKER),
        ("dast-docker", RuntimeKind.DOCKER),
    }
    with TestClient(create_app(config, database=database)) as api:
        info = api.get(
            "/v1/capabilities", headers={"Authorization": "Bearer client-secret"}
        ).json()
    assert info["browser_service_runtime_profiles"] == []
    with pytest.raises(DispatcherStateError, match="runtime profile"):
        service.create(
            run_spec.model_copy(
                update={
                    "run_id": "bad-profile",
                    "runtime": run_spec.runtime.model_copy(
                        update={"profile": "missing-profile"}
                    ),
                }
            ),
            client_id="cyber-agent",
        )


def test_router_checks_namespace_owner_and_stale_handles(database):
    now = utcnow()
    handle = EnvironmentHandle(
        id="env-mixed", external_id="external", state="active", links={}
    )
    with database.transaction() as conn:
        conn.execute(
            insert(environments).values(
                id=handle.id,
                external_id=handle.external_id,
                client_id="owner",
                environment_key_sha256="a" * 64,
                runtime_kind=RuntimeKind.DOCKER.value,
                runtime_profile="profile",
                deployment_id="test",
                state="active",
                spec_sha256="b" * 64,
                created_at=now,
                updated_at=now,
                last_used_at=now,
            )
        )
    backend = Mock()
    router = RuntimeRouter(database, backend)
    router.get(handle.id, "owner")
    router.handle(handle.id, "owner")
    router.write_text(handle, "/file", "value")
    router.read_text(handle, "/file")
    router.start_process(handle, command=["true"])
    router.browser_request(handle, {"operation": "status"})
    router.stop(handle)
    RuntimeRouter(database, backend).destroy(handle)
    backend.get.assert_called_once_with(handle.id, "owner")
    backend.write_text.assert_called_once_with(handle, "/file", "value")
    backend.browser_request.assert_called_once_with(handle, {"operation": "status"})
    backend.destroy.assert_called_once_with(handle)
    with pytest.raises(LookupError):
        router.get(handle.id, "other-user")
    with pytest.raises(LookupError):
        router.stop(EnvironmentHandle(handle.id, "stale", "active", {}))
    with pytest.raises(LookupError):
        RuntimeRouter(database, backend, namespace="other").get(handle.id, "owner")


def test_router_forwards_every_runtime_method():
    # Production always runs behind the router; tests that use one backend directly
    # cannot see a missing forwarder (browser_request once failed only live).
    assert {
        name
        for name in vars(ExecutionRuntime)
        if not name.startswith("_") and not hasattr(RuntimeRouter, name)
    } == set()


def test_factory_initializes_the_docker_backend_once(database, config, monkeypatch):
    from agent_dispatcher.runtimes.factory import create_runtime

    docker = Mock()
    monkeypatch.setattr("agent_dispatcher.runtimes.docker.DockerRuntime", docker)
    runtime = create_runtime(database, two_profile_config(config))
    assert runtime.backend is docker.return_value
    docker.assert_called_once()
    docker.return_value.cleanup_orphans.assert_called_once_with(destroy=True)
    runtime.close()
    docker.return_value.close.assert_called_once()


def test_capabilities_report_browser_service_runtime_profiles(database, config):
    data = config.model_dump()
    data["runtime_profiles"]["browser-v2"] = {
        "backend": "docker", "image": "unused",
        "env": {"CYBER_AGENT_BROWSER_SERVICE": "1"},
        "options": {"browser_state_volume": True},
    }
    # The env flag without the persistent state volume is not a browser service runtime.
    data["runtime_profiles"]["browser-no-volume"] = {
        "backend": "docker", "image": "unused", "env": {"CYBER_AGENT_BROWSER_SERVICE": "1"},
    }
    config = DispatcherConfig.model_validate(data)
    with TestClient(create_app(config, database=database)) as api:
        info = api.get(
            "/v1/capabilities", headers={"Authorization": "Bearer client-secret"}
        ).json()
    assert info["browser_service_runtime_profiles"] == ["browser-v2"]
