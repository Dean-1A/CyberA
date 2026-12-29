"""Decide Quiet Mode: reconcile against real trigger and
open-goal queries on SQLite; only the rest of persistence is stubbed."""

from contextlib import contextmanager
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    insert,
    select,
    update,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.api.dependencies import services
from cyber_agent.api.errors import install_errors
from cyber_agent.core.projects.models import (
    CAPABILITIES,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import routes as project_routes
from cyber_agent.scenarios.investigation.dast.models import CreateDastProject
from cyber_agent.scenarios.investigation.fgs import scheduler
from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE, EXECUTE
from tests.binding_support import binding_stub


@pytest.fixture
def world(monkeypatch):
    """A DAST project mid-run: one Execute in flight, the last Decide
    succeeded a minute ago, and routine events have arrived since."""
    metadata = MetaData()
    events = Table(
        "planning_events", metadata,
        Column("pk_id", Integer, primary_key=True),
        Column("project_id", String),
        Column("frontier_revision", Integer),
        Column("source_kind", String),
        Column("source_id", String),
    )
    subgoals = Table(
        "subgoals", metadata,
        Column("pk_id", Integer, primary_key=True),
        Column("project_id", String),
        Column("id", String),
        Column("goal_id", String),
        Column("status", String),
    )
    aggregate = Table(
        "aggregate", metadata,
        Column("project_id", String, primary_key=True),
        Column("reason_goal_fingerprint", String),
    )
    monkeypatch.setattr(repo, "planning_events", events)
    monkeypatch.setattr(repo, "subgoals", subgoals)
    monkeypatch.setattr(repo, "aggregate", aggregate)
    engine = create_engine("sqlite://")
    metadata.create_all(engine)
    conn = engine.connect()
    conn.execute(insert(aggregate).values(project_id="p1"))
    conn.execute(insert(subgoals).values(
        project_id="p1", id="sg1", goal_id="g1", status="open"))

    state = {
        "phase": "solving",
        "active_goal_id": "g1",
        "next_reason_at": None,
        "frontier_revision": 1,
        "reason_checkpoint_revision": 1,
        "decide_quiet_mode": True,
        "reason_goal_fingerprint": None,
    }

    def baseline():
        """What a successful Decide records as it finishes."""
        repo.record_goal_fingerprint(conn, "p1", "g1")
        state["reason_goal_fingerprint"] = conn.execute(
            select(aggregate.c.reason_goal_fingerprint)
        ).scalar_one()

    def event(kind, identity):
        state["frontier_revision"] += 1
        conn.execute(insert(events).values(
            project_id="p1", frontier_revision=state["frontier_revision"],
            source_kind=kind, source_id=identity,
        ))

    def run(id, kind, status, *, work_ref=None, finished_ago=60):
        finished = utc_now() - timedelta(seconds=finished_ago)
        return SimpleNamespace(
            run_id=id, task_kind=kind, status=status, work_ref=work_ref,
            context={"goal_id": "g1"}, llm_model_id="m1",
            spec=SimpleNamespace(resume_session_from=None, llm_model_id="m1"),
            finished_at=finished, updated_at=finished,
        )

    runs = [
        run("decide1", DECIDE, "succeeded"),
        run("exec1", EXECUTE, "running", work_ref="i1"),
    ]
    intents = [{
        "id": "i1", "goal_id": "g1", "concluded_at": None,
        "execution_json": {}, "claimed_run_id": "exec1",
    }]

    def draft(conn, project, state, runs, kind, intent, **kwargs):
        return SimpleNamespace(
            kind=kind, work_ref=intent["id"] if intent else None, context={},
            spec=SimpleNamespace(correlation=SimpleNamespace(task_kind=kind)),
        )

    project = SimpleNamespace(
        id="p1", status=ProjectStatus.ACTIVE, capabilities=("quiet_decide",)
    )
    scenario = SimpleNamespace(
        binding=binding_stub(project_type="dast"),
        config=SimpleNamespace(max_scenario_attempts=3),
        expire_project=Mock(return_value=False),
        project_limit=Mock(return_value=2),
        draft_run=Mock(side_effect=draft),
        claim_draft=Mock(),
    )
    monkeypatch.setattr(scheduler.repo, "scope", lambda *a, **kw: (project, state))
    monkeypatch.setattr(scheduler.repo, "rows", lambda *a, **kw: intents)
    monkeypatch.setattr(scheduler, "list_runs", lambda *a, **kw: runs)
    monkeypatch.setattr(scheduler, "quota_failed", lambda run: False)
    monkeypatch.setattr(
        scheduler, "load_settings",
        lambda conn: SimpleNamespace(
            agent_runtime=SimpleNamespace(min_reason_interval_seconds=15)
        ),
    )
    monkeypatch.setattr(scheduler.graph, "claimable_steps", lambda *a, **kw: [])

    def decides():
        drafts = scheduler.reconcile(scenario, conn, project, 2)
        return [d for d in drafts if d.kind == DECIDE]

    baseline()
    event("fact", "f1")
    event("step", "i0")
    yield SimpleNamespace(
        conn=conn, state=state, runs=runs, run=run, event=event, project=project,
        baseline=baseline, subgoals=subgoals, decides=decides,
    )
    conn.close()
    engine.dispose()


def test_skips_while_execute_runs_and_the_open_goal_set_is_unchanged(world):
    assert world.decides() == []


def test_a_changed_open_goal_set_wakes_decide(world):
    world.conn.execute(insert(world.subgoals).values(
        project_id="p1", id="sg2", goal_id="g1", status="open"))
    assert len(world.decides()) == 1


def test_a_closed_subgoal_also_changes_the_set(world):
    world.conn.execute(
        update(world.subgoals).where(world.subgoals.c.id == "sg1")
        .values(status="achieved")
    )
    assert len(world.decides()) == 1


def test_without_a_running_execute_decide_wakes(world):
    world.runs[:] = [world.runs[0]]
    assert len(world.decides()) == 1


@pytest.mark.parametrize("urgent", ["hint", "finding", "model_recovery"])
def test_an_urgent_event_behind_many_facts_still_wakes_decide(world, urgent):
    world.event(urgent, "x1")
    for index in range(12):
        world.event("fact", f"f{index + 10}")
    # The windowed view the old Quiet Mode read no longer shows the event.
    window = repo.pending_triggers(world.conn, "p1", 1)
    assert {"kind": urgent, "id": "x1"} not in window
    [decide] = world.decides()
    assert decide.context["trigger_sources"] == window


def test_switched_off_plans_on_every_event_as_before(world):
    world.state["decide_quiet_mode"] = False
    [decide] = world.decides()
    assert decide.context["reason_cause"] == "frontier"


def test_the_heartbeat_wakes_deferred_events(world):
    world.runs[0] = world.run(
        "decide1", DECIDE, "succeeded",
        finished_ago=scheduler.QUIET_HEARTBEAT_SECONDS + 1,
    )
    assert len(world.decides()) == 1


def test_nothing_pending_stays_quiet_whatever_the_mode(world):
    world.state["reason_checkpoint_revision"] = world.state["frontier_revision"]
    assert world.decides() == []
    world.state["decide_quiet_mode"] = False
    assert world.decides() == []


@pytest.mark.parametrize("doubt", ["no_baseline", "decide_failed", "goal_reset"])
def test_doubt_about_the_baseline_plans(world, doubt):
    if doubt == "no_baseline":
        world.state["reason_goal_fingerprint"] = None
    elif doubt == "decide_failed":
        world.runs[0] = world.run("decide1", DECIDE, "failed")
    else:
        world.state["reason_checkpoint_revision"] = None
    assert len(world.decides()) == 1


def test_a_failing_check_plans_rather_than_skips(world, monkeypatch):
    monkeypatch.setattr(
        scheduler.repo, "open_goal_fingerprint",
        Mock(side_effect=RuntimeError("boom")),
    )
    assert len(world.decides()) == 1


def test_the_project_setting_turns_quiet_mode_off(world, monkeypatch):
    monkeypatch.setattr(
        scheduler, "quiet_skip", Mock(side_effect=AssertionError("checked"))
    )
    world.state["decide_quiet_mode"] = False
    assert len(world.decides()) == 1


def test_scenes_without_quiet_decide_never_go_quiet(world, monkeypatch):
    monkeypatch.setattr(
        scheduler, "quiet_skip", Mock(side_effect=AssertionError("checked"))
    )
    world.project.capabilities = ()
    assert len(world.decides()) == 1


def test_fingerprint_covers_only_the_active_goal_and_its_open_subgoals(world):
    before = repo.open_goal_fingerprint(world.conn, "p1", "g1")
    for row in (
        {"id": "sg9", "goal_id": "g2", "status": "open"},
        {"id": "sg8", "goal_id": "g1", "status": "abandoned"},
        {"id": "sg7", "goal_id": "g1", "status": "open", "project_id": "p2"},
    ):
        world.conn.execute(insert(world.subgoals).values({"project_id": "p1", **row}))
    assert repo.open_goal_fingerprint(world.conn, "p1", "g1") == before
    assert repo.open_goal_fingerprint(world.conn, "p1", "g2") != before


def test_new_dast_projects_start_without_quiet_mode():
    body = {"project_type": "dast", "entry_url": "https://target.example/"}
    assert CreateDastProject.model_validate(body).decide_quiet_mode is False
    assert CreateDastProject.model_validate(
        {**body, "decide_quiet_mode": True}
    ).decide_quiet_mode is True
    with pytest.raises(ValueError):
        CreateDastProject.model_validate({**body, "decide_quiet_mode": "off"})


def test_project_settings_route_toggles_quiet_mode():
    # StaticPool: the route's thread and the test share one in-memory database.
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    metadata = MetaData()
    Table(
        t.investigation_projects.name, metadata,
        Column("project_id", String, primary_key=True),
        Column("decide_quiet_mode", Integer),
        Column("egress_pacing", String),
        Column("operator_attended", Integer),
        Column("egress_headers_json", String),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(insert(metadata.tables[t.investigation_projects.name]).values(
            project_id="p1", decide_quiet_mode=1, operator_attended=0))
    seen = []

    @contextmanager
    def mutation(project_id, *, project_type=None, capability=None):
        seen.append((project_id, project_type))
        project = SimpleNamespace(
            id=project_id, capabilities=CAPABILITIES[ProjectType.DAST],
            require_capability=lambda name: None,
        )
        with engine.begin() as conn:
            yield conn, project

    app = FastAPI()
    install_errors(app)
    app.include_router(project_routes.router)
    app.dependency_overrides[services] = lambda: SimpleNamespace(
        projects=SimpleNamespace(mutation=mutation)
    )
    client = TestClient(app)
    response = client.put(
        "/api/projects/p1/settings", json={"decide_quiet_mode": False}
    )
    assert response.status_code == 200
    assert response.json()["decide_quiet_mode"] is False
    assert seen == [("p1", None)]
    with engine.connect() as conn:
        assert conn.execute(
            select(metadata.tables[t.investigation_projects.name].c.decide_quiet_mode)
        ).scalar_one() == 0
    assert client.put(
        "/api/projects/p1/settings", json={"decide_quiet_mode": "no"}
    ).status_code == 422
    engine.dispose()
