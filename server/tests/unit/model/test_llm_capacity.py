from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from dispatcher_contracts import AgentRunSpecV1, Capabilities, Run, canonical_sha256
from pydantic import ValidationError

from cyber_agent.core.runs.capacity import CapacityAdmission, CapacityDeferred
from cyber_agent.core.runs.client import DispatcherClient, DispatcherServerConfig
from tests.llm_capacity_support import capacity_snapshot


def spec(worker="test-worker", runtime="test-code"):
    return AgentRunSpecV1.create(
        run_id="project/test/1",
        correlation={
            "project_id": "project",
            "scenario": "dast",
            "task_kind": "test",
        },
        worker_profile=worker,
        llm_model_id="model-b" if worker == "other-worker" else "model-a",
        runtime={"kind": "docker", "profile": runtime, "environment_key": "project"},
        prompt="unchanged model and session",
        result_tools=[{"name": "submit", "input_schema": {"type": "object"}}],
    )


def test_connection_config_does_not_own_admission(monkeypatch):
    for name, value in {
        "URL": "http://dispatcher.test/",
        "TOKEN": "client",
        "CALLBACK_TOKEN": "callback",
    }.items():
        monkeypatch.setenv("CYBER_AGENT_DISPATCHER_" + name, value)
    config = DispatcherServerConfig.from_env()
    assert config.base_url == "http://dispatcher.test"
    assert "max_active_runs" not in config.__dataclass_fields__
    assert "max_running_projects" not in config.__dataclass_fields__


def test_authenticated_capacity_http_and_strict_new_dto():
    payload = capacity_snapshot().model_dump(mode="json")
    config = DispatcherServerConfig(
        base_url="http://dispatcher.test", token="client", callback_token="callback"
    )

    def transport(request):
        assert request.url.path == "/v1/llm/capacity"
        assert request.headers["Authorization"] == "Bearer client"
        return httpx.Response(200, json=payload)

    with httpx.Client(
        base_url=config.base_url,
        headers={"Authorization": "Bearer client"},
        transport=httpx.MockTransport(transport),
    ) as http:
        client = DispatcherClient(config, client=http)
        assert client.get_llm_capacity().effective_capacity == 8
        payload["keys"] = ["must-not-be-exposed"]
        with pytest.raises(ValidationError):
            client.get_llm_capacity()


@pytest.mark.parametrize("status", [401, 404, 503])
def test_capacity_api_errors_are_not_unbounded(status):
    config = DispatcherServerConfig(
        base_url="http://dispatcher.test", token="client", callback_token="callback"
    )
    with httpx.Client(
        base_url=config.base_url,
        transport=httpx.MockTransport(lambda r: httpx.Response(status)),
    ) as http:
        client = DispatcherClient(config, client=http)
        with pytest.raises(httpx.HTTPStatusError):
            client.get_llm_capacity()
        cache = CapacityAdmission()
        cache.refresh(client)
        assert cache.total() == cache.available() == 0


def test_overlapping_model_profiles_do_not_sum_or_double_subtract():
    cache = CapacityAdmission()
    cache.refresh(
        SimpleNamespace(
            get_llm_capacity=lambda: capacity_snapshot(total=8, available=3)
        )
    )
    assert cache.total() == 8  # models both show 8, but the shared total isn't 16
    assert cache.available() == 3  # already subtracts five running leases
    cache.require([spec(), spec("other-worker")])
    cache.committed([spec(), spec("other-worker")])
    assert cache.available() == 1
    with pytest.raises(CapacityDeferred):
        cache.require([spec(), spec("other-worker")])


@pytest.mark.parametrize(
    "change",
    [
        "not-ready",
        "expired",
        "future",
        "naive",
        "reversed",
        "zero",
        "duplicate-profiles",
    ],
)
def test_invalid_or_zero_snapshots_fail_closed(change):
    now = datetime.now(UTC)
    updates = {
        "not-ready": {"ready": False},
        "expired": {
            "snapshot_at": now - timedelta(seconds=30),
            "valid_until": now - timedelta(seconds=1),
        },
        "future": {"snapshot_at": now + timedelta(seconds=1)},
        "naive": {"snapshot_at": now.replace(tzinfo=None)},
        "reversed": {"valid_until": now - timedelta(seconds=1)},
        "zero": {"effective_available": 0},
        "duplicate-profiles": {"profiles": [capacity_snapshot().profiles[0]] * 2},
    }[change]
    cache = CapacityAdmission()
    cache.refresh(
        SimpleNamespace(get_llm_capacity=lambda: capacity_snapshot(**updates))
    )
    assert cache.available() == 0
    with pytest.raises(CapacityDeferred):
        cache.require([spec()])


def test_cache_failure_ttl_monotonic_and_replayed_snapshot(monkeypatch, caplog):
    clock = [100.0]
    monkeypatch.setattr(
        "cyber_agent.core.runs.capacity.time.monotonic", lambda: clock[0]
    )
    snapshot = capacity_snapshot(valid_until=datetime.now(UTC) + timedelta(hours=1))
    client = Mock()
    client.get_llm_capacity.return_value = snapshot
    cache = CapacityAdmission()
    cache.refresh(client)
    cache.committed([spec()])
    cache.refresh(client)
    assert cache.available() == 7
    client.get_llm_capacity.side_effect = httpx.ReadTimeout("secret-value")
    clock[0] += 10
    cache.refresh(client)
    assert cache.available() == 7
    assert "secret-value" not in caplog.text
    clock[0] += 6
    assert cache.available() == 0
    client.get_llm_capacity.side_effect = None
    cache.refresh(client)  # same timestamp cannot restore TTL or debit
    assert cache.available() == 0
    client.get_llm_capacity.return_value = capacity_snapshot()
    cache.refresh(client)
    assert cache.available() == 8


@pytest.mark.parametrize(
    "worker,runtime", [("invisible", "test-code"), ("test-worker", "unsupported")]
)
def test_actual_frozen_profile_and_runtime_must_be_visible(worker, runtime):
    cache = CapacityAdmission()
    cache.refresh(SimpleNamespace(get_llm_capacity=lambda: capacity_snapshot()))
    with pytest.raises(CapacityDeferred):
        cache.require([spec(worker, runtime)])


def test_profile_available_budget_is_separate_but_not_added():
    snapshot = capacity_snapshot()
    snapshot.profiles[0].effective_available = 1
    cache = CapacityAdmission()
    cache.refresh(SimpleNamespace(get_llm_capacity=lambda: snapshot))
    cache.require([spec()])
    cache.committed([spec()])
    assert cache.available() == 7
    with pytest.raises(CapacityDeferred):
        cache.require([spec()])
    cache.require([spec("other-worker")])


def test_contracts_are_strict_and_model_is_part_of_hash():
    assert "llm_model_id" in AgentRunSpecV1.model_fields
    assert Run.model_config["extra"] == Capabilities.model_config["extra"] == "forbid"
    for model in [Run, Capabilities]:
        with pytest.raises(ValidationError) as exc:
            model.model_validate({"llm_capacity": {}})
        assert any(e["type"] == "extra_forbidden" for e in exc.value.errors())
    assert canonical_sha256(spec()) == canonical_sha256(
        AgentRunSpecV1.model_validate(spec().model_dump())
    )
    assert canonical_sha256(spec()) != canonical_sha256(
        spec().model_copy(update={"llm_model_id": "other-model"})
    )
    from tests.contract_sync import assert_contract_copies

    assert_contract_copies(Path(__file__).resolve().parents[3])


def test_browser_service_profiles_refresh_at_most_once_a_minute_and_survive_outages(monkeypatch):
    from cyber_agent.core.runs import capacity as capacity_module

    clock = [1000.0]
    monkeypatch.setattr(capacity_module.time, "monotonic", lambda: clock[0])
    answers = [["browser-v1"], RuntimeError("down"), ["browser-v1", "browser-v2"]]
    calls = []

    def capabilities():
        calls.append(clock[0])
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(browser_service_runtime_profiles=answer)

    client = SimpleNamespace(capabilities=capabilities, get_llm_capacity=lambda: None)
    cache = CapacityAdmission()
    assert cache.browser_service_profiles is None
    cache.refresh(client)
    assert cache.browser_service_profiles == {"browser-v1"}
    clock[0] += 30
    cache.refresh(client)
    assert len(calls) == 1  # cached
    clock[0] += 31
    cache.refresh(client)  # outage keeps the last answer and retries next tick
    assert cache.browser_service_profiles == {"browser-v1"}
    cache.refresh(client)
    assert cache.browser_service_profiles == {"browser-v1", "browser-v2"}
    # A Dispatcher that does not report the field is unknown, not "no browser service".
    old = CapacityAdmission()
    old.refresh(SimpleNamespace(
        capabilities=lambda: Capabilities.model_validate({
            "service_version": "0", "runtime_profiles": [], "worker_profiles": [],
            "approval_profiles": [], "approval_worker_profiles": []}),
        get_llm_capacity=lambda: None))
    assert old.browser_service_profiles is None
