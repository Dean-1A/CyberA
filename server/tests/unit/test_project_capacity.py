"""Business admission limits stay unchanged when separated from orchestration."""

from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cyber_agent.core.model_settings import Admission
from cyber_agent.core.projects.models import Project, ProjectStatus, ProjectType
from cyber_agent.core.runs.capacity import (
    project_capacity,
    project_slot_available,
    running_projects,
)


def project(number, kind=ProjectType.DAST):
    return Project(
        id=f"proj_{number:032x}",
        project_type=kind,
        title="capacity test",
        status="active",
        created_at=datetime(2026, 1, 1),
        updated_at=datetime(2026, 1, 1),
    )


@pytest.mark.parametrize(
    "settings,total,available,own,other,held,expected",
    [
        ({}, 8, 8, 0, 0, 0, 3),
        ({}, 8, 1, 0, 0, 0, 1),
        ({}, 8, 0, 0, 0, 0, 0),
        ({}, 0, 0, 0, 0, 0, 0),
        ({"max_active_runs": 2}, 8, 8, 0, 1, 0, 1),
        ({"max_active_runs": 1}, 8, 8, 1, 1, 0, 0),
        ({"max_running_projects": 1}, 8, 8, 0, 1, 0, 0),
        ({"max_running_projects": 1}, 8, 8, 1, 0, 0, 2),
        ({}, 8, 8, 1, 0, 1, 1),
        ({}, 8, 8, 0, 0, 3, 0),
        ({"max_running_projects": 1}, 8, 8, 0, 0, 1, 2),
        ({"scenarios": {"dast": {"max_active_runs": 2}}}, 8, 8, 0, 1, 0, 1),
        ({"scenarios": {"dast": {"max_running_projects": 1}}}, 8, 8, 0, 1, 0, 0),
        ({"scenarios": {"dast": {"project_run_limit": 1}}}, 8, 8, 0, 0, 0, 1),
    ],
)
def test_admission_limits(
    monkeypatch, settings, total, available, own, other, held, expected
):
    target, peer = project(1), project(2)
    assert (
        capacity(
            monkeypatch, target, peer, settings, total, available, own, other, held
        )
        == expected
    )


def capacity(
    monkeypatch,
    target,
    peer,
    settings,
    total=8,
    available=8,
    own=0,
    other=0,
    held=0,
    project_limit=None,
    admitted=False,
    peer_admitted=False,
):
    if not own and not held and not admitted:
        target = target.model_copy(update={"status": ProjectStatus.WAITING})
    if not other and not peer_admitted:
        peer = peer.model_copy(update={"status": ProjectStatus.PAUSED})
    if "scenarios" not in settings:
        limit = 3 if project_limit is None else project_limit
        settings = {**settings, "scenarios": {"dast": {"project_run_limit": limit}}}
    monkeypatch.setattr(
        "cyber_agent.core.runs.capacity.load_settings",
        lambda conn: SimpleNamespace(admission=Admission.model_validate(settings)),
    )
    conn = Mock(info={"cyber_agent_namespace": "test"})
    counts = Mock()
    counts.all.return_value = [(target.id, own), (peer.id, other)]
    owners = Mock()
    owners.mappings.return_value = [
        owner.model_dump(exclude={"capabilities"}) for owner in (target, peer)
    ]
    conn.execute.side_effect = [counts, owners]
    scenario = SimpleNamespace(
        held_run_ids=lambda conn, owner: (
            set(range(held)) if owner.id == target.id else set()
        ),
    )
    scenarios = SimpleNamespace(
        project_types=tuple(ProjectType), get=lambda kind: scenario
    )
    admission = SimpleNamespace(total=lambda: total, available=lambda: available)
    result = project_capacity(conn, target, scenarios, admission)
    # Both occupancy and owner queries must retain environment filtering.
    for call in conn.execute.call_args_list:
        query = call.args[0].compile()
        assert "namespace" in str(query)
        assert "test" in query.params.values()
    return result


def test_admission_uses_the_scheduler_project_limit(monkeypatch):
    # Admission and the scheduler read the same per-project limit.
    target, peer = project(1, ProjectType.DAST), project(2)
    assert capacity(monkeypatch, target, peer, {}, project_limit=2) == 2
    assert (
        capacity(
            monkeypatch,
            target,
            peer,
            {"scenarios": {"dast": {"project_run_limit": 5}}},
            project_limit=5,
        )
        == 5
    )


@pytest.mark.parametrize("status", ["active", "initializing"])
def test_admitted_project_keeps_slot_between_runs(monkeypatch, status):
    target = project(1).model_copy(update={"status": ProjectStatus.WAITING})
    peer = project(2).model_copy(update={"status": ProjectStatus(status)})
    assert capacity(
        monkeypatch, target, peer, {"max_running_projects": 1}, peer_admitted=True,
    ) == 0


def test_verifying_project_holds_slot_only_with_pending_runs(monkeypatch):
    target = project(1).model_copy(update={"status": ProjectStatus.WAITING})
    peer = project(2).model_copy(update={"status": ProjectStatus.VERIFYING})
    settings = {"max_running_projects": 1}
    assert capacity(monkeypatch, target, peer, settings, peer_admitted=True) == 3
    assert capacity(monkeypatch, target, peer, settings, other=1) == 0


def test_running_projects_is_the_one_slot_definition():
    statuses = ("active", "initializing", "verifying", "paused", "waiting", "verifying")
    owners = [
        project(i).model_copy(update={"status": ProjectStatus(status)})
        for i, status in enumerate(statuses)
    ]
    # VERIFYING holds a slot only through its own pending Runs.
    pending = {owners[2].id: 0, owners[5].id: 1}
    assert running_projects(pending, owners) == {
        owner.id: ProjectType.DAST for owner in (owners[0], owners[1], owners[5])
    }


def test_slot_gate_uses_scenario_defaults_and_keeps_held_slots():
    settings = Admission.model_validate({"max_running_projects": 10})
    five = {f"p{i}": ProjectType.DAST for i in range(5)}
    # An unconfigured scenario still has the ScenarioAdmission default of five.
    assert not project_slot_available(settings, five, "new", ProjectType.DAST)
    # Another scenario's projects count only towards the global limit.
    other = "other-scenario"
    assert project_slot_available(settings, five, "new", other)
    assert project_slot_available(settings, five, "p0", ProjectType.DAST)
    full = Admission.model_validate({"max_running_projects": 5})
    assert not project_slot_available(full, five, "new", other)
