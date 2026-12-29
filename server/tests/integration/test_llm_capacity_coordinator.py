from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import httpx
import pytest
from dispatcher_contracts import AgentRunSpecV1

from cyber_agent.core.model_settings import ModelSettingsStore, SettingsChange
from cyber_agent.core.projects.models import ProjectStatus, ProjectType, new_project_id
from cyber_agent.core.projects.repository import (
    get_project,
    insert_project,
    set_status,
    set_title,
)
from cyber_agent.core.runs.coordinator import RunCoordinator
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import list_runs
from tests.integration import test_run_coordinator as coordinator_tests
from tests.integration.test_run_coordinator import callback, first_run
from tests.llm_capacity_support import capacity_snapshot
from tests.model_settings_support import directory_example

rig = coordinator_tests.rig


def configure_admission(
    rig, *, max_active_runs="auto", max_running_projects=64, project_run_limit=2
):
    store = ModelSettingsStore(rig.db)
    saved = store.get()
    store.apply(
        SettingsChange(
            expected_version=saved.version,
            stage_routes=saved.stage_routes,
            agent_runtime=saved.agent_runtime,
            admission={
                "max_active_runs": max_active_runs,
                "max_running_projects": max_running_projects,
                "scenarios": {
                    kind.value: {
                        "max_running_projects": 64,
                        "project_run_limit": project_run_limit,
                    }
                    for kind in ProjectType
                },
            },
        ),
        directory_example(),
    )


def enable_capacity(rig, **admission):
    configure_admission(rig, **admission)
    rig.coordinator = RunCoordinator(
        rig.db,
        rig.coordinator.scenarios,
        rig.coordinator.config,
        client=rig.client,
    )

    def capacity():
        rig.client.no_transaction()
        return rig.snapshot

    rig.snapshot = capacity_snapshot()
    rig.client.get_llm_capacity = Mock(side_effect=capacity)
    return rig.coordinator


def test_auto_running_projects_can_exceed_legacy_five(rig):
    coordinator = enable_capacity(rig, project_run_limit=1)
    while len(rig.owners) < 9:
        owner = rig.owners[0].model_copy(update={"id": new_project_id()})
        with rig.db.transaction() as conn:
            insert_project(conn, owner)
        rig.owners.append(owner)
    coordinator.tick()
    assert len({s["correlation"]["project_id"] for s in rig.client.specs}) == 8


def test_dispatcher_available_is_not_reduced_by_local_occupied_twice(rig):
    rig.adapters[0].repeat = True
    first_run(rig)
    first_run(rig)
    coordinator = enable_capacity(rig, project_run_limit=8)
    rig.snapshot = capacity_snapshot(total=8, available=1)
    assert coordinator.reconcile_project(rig.owners[0].id)
    assert len(rig.client.specs) == 3


def test_auto_exceeds_legacy_defaults_but_keeps_project_limits(rig):
    coordinator = enable_capacity(rig, project_run_limit=10)
    adapter = rig.adapters[0]
    adapter.repeat = True
    for _ in range(10):
        coordinator.reconcile_project(rig.owners[0].id)
    assert len(rig.client.specs) == 8  # not 6, or sum(models)=16
    assert coordinator._capacity_admission.available() == 0


@pytest.mark.parametrize(
    "field,value",
    [("max_active_runs", 2), ("max_running_projects", 1), ("project_run_limit", 1)],
)
def test_auto_and_explicit_business_caps(rig, field, value):
    coordinator = enable_capacity(rig, **{field: value})
    if field == "max_running_projects":
        with rig.db.transaction() as conn:
            for owner in rig.owners:
                set_status(conn, owner.id, ProjectStatus.WAITING)
        coordinator.tick()
    for adapter in rig.adapters:
        adapter.repeat = True
    for _ in range(4):
        for owner in rig.owners:
            coordinator.reconcile_project(owner.id)
    project_ids = [s["correlation"]["project_id"] for s in rig.client.specs]
    if field == "max_active_runs":
        assert len(project_ids) == value
    elif field == "max_running_projects":
        assert len(set(project_ids)) == value
    else:
        assert all(project_ids.count(p) == 1 for p in set(project_ids))


def test_explicit_business_caps_still_require_registry_capacity(rig):
    coordinator = enable_capacity(
        rig, max_active_runs=6, max_running_projects=5, project_run_limit=1
    )
    rig.adapters[0].repeat = True
    rig.snapshot = capacity_snapshot(available=0)
    assert not coordinator.reconcile_project(rig.owners[0].id)
    assert rig.client.specs == []
    rig.snapshot = capacity_snapshot()
    assert coordinator.reconcile_project(rig.owners[0].id)
    assert not coordinator.reconcile_project(rig.owners[0].id)
    coordinator.tick()
    assert rig.client.get_llm_capacity.call_count == 4
    assert (
        sum(
            s["correlation"]["project_id"] == rig.owners[0].id for s in rig.client.specs
        )
        == 1
    )


def test_auto_scenario_limit_and_held_continuation_fail_closed(rig):
    parent = first_run(rig)
    rig.coordinator.results.receive(callback(parent.spec))
    adapter = rig.adapters[0]
    adapter.project_run_limit = 1
    adapter.held_run_ids = lambda conn, project: {parent.run_id}

    def reconcile(conn, project, capacity, *, admit):
        assert capacity == 1
        set_title(conn, project.id, "continuation checkpoint")
        return [
            RunDraft(
                spec=parent.spec.model_copy(
                    update={
                        "run_id": parent.run_id + "/conclude",
                        "resume_session_from": parent.run_id,
                    }
                )
            )
        ]

    adapter.reconcile = Mock(side_effect=reconcile)
    coordinator = enable_capacity(rig, project_run_limit=1)
    for snapshot in [
        capacity_snapshot(available=0),
        capacity_snapshot(
            snapshot_at=datetime.now(UTC) - timedelta(seconds=30),
            valid_until=datetime.now(UTC) - timedelta(seconds=1),
        ),
    ]:
        rig.snapshot = snapshot
        assert not coordinator.reconcile_project(parent.project_id)
        with rig.db.connection() as conn:
            assert len(list_runs(conn, parent.project_id)) == 1
            assert get_project(conn, parent.project_id).title == "committed"
    # A valid but exhausted pool permits control-only reconciliation. Its
    # attempted continuation is rolled back; an expired snapshot skips it.
    assert adapter.reconcile.call_count == 1
    rig.snapshot = capacity_snapshot(available=1)
    assert coordinator.reconcile_project(parent.project_id)
    child = rig.client.specs[-1]
    assert child["resume_session_from"] == parent.run_id
    assert child["runtime"] == parent.spec.runtime.model_dump(mode="json")
    assert child["worker_profile"] == parent.worker_profile
    assert coordinator._capacity_admission.available() == 0
    assert adapter.reconcile.call_count == 2


@pytest.mark.parametrize("blocked", ["profile", "runtime", "profile-zero"])
def test_blocked_actual_draft_rolls_back_scenario_writes_and_keeps_budget(rig, blocked):
    coordinator = enable_capacity(rig)
    adapter = rig.adapters[0]
    original = adapter.reconcile

    def reconcile(conn, project, capacity, *, admit):
        drafts = original(conn, project, capacity, admit=admit)
        set_title(conn, project.id, "uncommitted intent/checkpoint")
        return drafts

    adapter.reconcile = reconcile
    snapshot = capacity_snapshot()
    if blocked == "profile":
        snapshot.profiles = []
    elif blocked == "runtime":
        snapshot.profiles[0].runtime_profile = "wrong-runtime"
    else:
        snapshot.profiles[0].effective_available = 0
    rig.snapshot = snapshot
    assert not coordinator.reconcile_project(rig.owners[0].id)
    with rig.db.connection() as conn:
        assert get_project(conn, rig.owners[0].id).title == rig.owners[0].title
        assert list_runs(conn, rig.owners[0].id) == []
    assert coordinator._capacity_admission.available() == 8
    rig.snapshot = capacity_snapshot()
    assert coordinator.reconcile_project(rig.owners[0].id)
    assert coordinator._capacity_admission.available() == 7


def test_same_snapshot_global_budget_across_different_profiles(rig):
    coordinator = enable_capacity(rig, project_run_limit=8)
    rig.snapshot = capacity_snapshot(available=2)
    first_project = rig.owners[0].id
    for adapter in rig.adapters:
        adapter.repeat = True
        original = adapter.reconcile

        def reconcile(conn, project, capacity, *, admit, original=original):
            return [
                RunDraft(
                    spec=d.spec.model_copy(
                        update={
                            "worker_profile": "test-worker"
                            if project.id == first_project
                            else "other-worker",
                            "llm_model_id": "model-a"
                            if project.id == first_project
                            else "model-b",
                        }
                    )
                )
                for d in original(conn, project, capacity, admit=admit)
            ]

        adapter.reconcile = reconcile
    coordinator.tick()
    assert len(rig.client.specs) == 2
    coordinator.tick()  # repeated response must not refill local available
    assert len(rig.client.specs) == 2
    assert {s["worker_profile"] for s in rig.client.specs} == {
        "test-worker",
        "other-worker",
    }
    rig.snapshot = capacity_snapshot(available=1)
    coordinator.tick()
    assert len(rig.client.specs) == 3


def test_freeze_failure_does_not_debit_and_lost_http_does(rig, monkeypatch):
    coordinator = enable_capacity(rig)
    from cyber_agent.core.runs import coordinator as module

    original = module.freeze_run
    monkeypatch.setattr(
        module, "freeze_run", Mock(side_effect=RuntimeError("DB failed"))
    )
    with pytest.raises(RuntimeError):
        coordinator.reconcile_project(rig.owners[0].id)
    assert coordinator._capacity_admission.available() == 8
    monkeypatch.setattr(module, "freeze_run", original)
    rig.client.on_create = Mock(side_effect=httpx.ReadTimeout("lost"))
    with pytest.raises(httpx.ReadTimeout):
        coordinator.reconcile_project(rig.owners[0].id)
    assert coordinator._capacity_admission.available() == 7
    with rig.db.connection() as conn:
        assert len(list_runs(conn, rig.owners[0].id)) == 1


def test_unavailable_auto_still_syncs_frozen_runs_results_and_cancellation(rig):
    run = first_run(rig)
    second = first_run(rig, index=1)
    coordinator = enable_capacity(rig)
    rig.client.get_llm_capacity.side_effect = httpx.ReadTimeout("offline")
    rig.client.runs.pop(run.run_id)  # frozen create replay does not need new admission
    coordinator.tick()
    assert rig.client.specs[0] == rig.client.specs[2]
    assert len(rig.client.specs) == 3
    rig.adapters[0].fail_external = True
    with pytest.raises(RuntimeError):
        coordinator.results.receive(callback(run.spec))
    rig.adapters[0].fail_external = False
    coordinator.tick()  # result_committing recovery also ignores new admission failure
    assert coordinator.results.receive(callback(run.spec)).accepted
    with rig.db.connection() as conn:
        assert list_runs(conn, run.project_id)[0].status == "succeeded"
    # Another frozen run can still be cancelled while capacity is unavailable.
    coordinator.pause_project(second.project_id)
    assert (second.run_id, "stop") in rig.client.cancelled
    assert AgentRunSpecV1.model_validate(rig.client.specs[0]) == run.spec
