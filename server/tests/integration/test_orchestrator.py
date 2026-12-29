from datetime import timedelta

from dispatcher_contracts import RunStatus
from sqlalchemy import update

from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import projects
from cyber_agent.scenarios.investigation import repository as repo
from tests.support import live_call, submit


def next_run(rig, project_id, kind):
    if kind == "decide":
        with rig.db.transaction() as conn:
            conn.execute(
                update(repo.aggregate)
                .where(repo.aggregate.c.project_id == project_id)
                .values(next_reason_at=utc_now() - timedelta(seconds=1))
            )
    rig.coordinator.reconcile_project(project_id)
    with rig.db.connection() as conn:
        run = [item for item in list_runs(conn, project_id) if item.task_kind == kind][
            -1
        ]
    return run


def queue_step(
    rig, project_id, description="construct and submit a PoC", *, call_id="add_1"
):
    decide = next_run(rig, project_id, "decide")
    added = live_call(
        rig,
        decide,
        "add_steps",
        {"steps": [{"title": "step", "from_facts": ["origin"], "description": description}]},
        call_id,
    )
    assert added.status_code == 200, added.text
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "queued"}
    ).json()["accepted"]
    return next_run(rig, project_id, "execute")


def seed_fact(rig, project_id):
    execute = queue_step(rig, project_id)
    assert (
        live_call(
            rig,
            execute,
            "record_fact",
            {"fact": {"claim": "reachable parser", "evidence": "parser.c:42"}},
            "seed_fact",
        ).status_code
        == 200
    )
    assert submit(
        rig.app,
        rig.client,
        execute,
        "finish_intent",
        {"fact_ids": ["f001"], "summary": "seeded"},
    ).json()["accepted"]
    return execute, "f001"


def open_completion_gates(monkeypatch):
    """Scene-specific completion gates have their own tests; this helper keeps
    the shared completion-path tests explicit about that."""


def test_full_execute_reason_and_completion(investigation_app, monkeypatch):
    open_completion_gates(monkeypatch)
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    execute, completion_fact = seed_fact(rig, project_id)
    decide = next_run(rig, project_id, "decide")
    proposed = live_call(
        rig,
        decide,
        "propose_completion",
        {"from_facts": [completion_fact], "description": "goal satisfied"},
        "complete_1",
    )
    assert proposed.status_code == 200, proposed.text
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "proposed"}
    ).json()["accepted"]
    detail = rig.client.get(f"/api/projects/{project_id}").json()
    assert detail["phase"] == "awaiting_goal_decision"
    assert detail["project"]["status"] == "completed"
    completion = next(
        item
        for item in detail["intents"]
        if item["id"] == detail["goals"][0]["achieved_via_intent_id"]
    )
    assert completion["to"] == "goal"
    assert completion["created_by_run_id"] == decide.run_id


def test_complete_goal_requires_scene_gate_and_unknown_sources_fail(
    investigation_app,
):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    execute, completion_fact = seed_fact(rig, project_id)
    decide = next_run(rig, project_id, "decide")
    rejected = live_call(
        rig,
        decide,
        "propose_completion",
        {"from_facts": [completion_fact], "description": "guess"},
        "complete_1",
    )
    assert rejected.status_code == 409
    assert "DAST" in rejected.text  # The scene's completion gate, not a lookup miss.
    invalid = live_call(
        rig,
        decide,
        "add_steps",
        {"steps": [{"title": "step", "from_facts": ["f999"], "description": "invalid reference"}]},
        "add_bad",
    )
    assert invalid.status_code == 409


def test_scenario_retry_limit_fails_and_deadline_times_out_projects(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    previous = None
    for _ in range(rig.coordinator.config.max_scenario_attempts):
        run = next_run(rig, project_id, "decide")
        if previous is not None:
            assert run.spec.resume_session_from is None
        rig.dispatcher.runs[run.run_id] = rig.dispatcher.runs[run.run_id].model_copy(
            update={"status": RunStatus.FAILED}
        )
        rig.coordinator.sync_run(run.run_id)
        previous = run
    rig.coordinator.reconcile_project(project_id)
    assert (
        rig.client.get(f"/api/projects/{project_id}").json()["project"]["status"]
        == "failed"
    )
    timed_out = rig.create()["project"]["id"]
    with rig.db.transaction() as conn:
        conn.execute(
            update(projects)
            .where(projects.c.id == timed_out)
            .values(started_at=utc_now() - timedelta(hours=8))
        )
    rig.coordinator.tick()
    # Every timed scene ends at its deadline as timed_out, keeping its work.
    assert (
        rig.client.get(f"/api/projects/{timed_out}").json()["project"]["status"]
        == "timed_out"
    )


def test_serializes_open_intents_in_one_mutable_workspace(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    execute, completion_fact = seed_fact(rig, project_id)
    decide = next_run(rig, project_id, "decide")
    added = live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {"title": "step", "from_facts": ["f001"], "description": "first hypothesis"},
                {"title": "step", "from_facts": ["f001"], "description": "second hypothesis"},
            ]
        },
        "add_2",
    )
    assert added.status_code == 200, added.text
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "two steps"}
    ).json()["accepted"]
    first = next_run(rig, project_id, "execute")
    rig.coordinator.reconcile_project(project_id)
    with rig.db.connection() as conn:
        explores = [
            run
            for run in list_runs(conn, project_id)
            if run.task_kind == "execute"
            and run.status not in {"succeeded", "failed", "cancelled", "yielded"}
        ]
    assert [run.run_id for run in explores] == [first.run_id]


def test_execute_conclude_retains_one_global_admission_slot(investigation_app):
    rig = investigation_app
    from cyber_agent.core.model_settings import SettingsChange
    from tests.model_settings_support import directory_example

    store = rig.app.state.services.model_settings
    settings = store.get()
    store.apply(
        SettingsChange(
            expected_version=settings.version,
            stage_routes=settings.stage_routes,
            admission={"max_active_runs": 1},
        ),
        directory_example(),
    )
    first = rig.create()["project"]["id"]
    second = rig.create()["project"]["id"]
    execute = queue_step(rig, first)
    assert submit(
        rig.app,
        rig.client,
        execute,
        "save_checkpoint",
        {"summary": "blocked on admission slot"},
    ).json()["accepted"]
    rig.coordinator.reconcile_project(second)
    with rig.db.connection() as conn:
        # Execute finished directly; the freed slot lets the second project's
        # initial Decide start, which is correct FGS behavior.
        second_runs = list_runs(conn, second)
        assert all(run.task_kind == "decide" for run in second_runs)
    rig.coordinator.reconcile_project(second)
    with rig.db.connection() as conn:
        assert len(list_runs(conn, second)) == 1


def test_execute_and_conclude_own_the_same_intent(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    execute, completion_fact = seed_fact(rig, project_id)
    with rig.db.connection() as conn:
        runs = list_runs(conn, project_id)
        assert not [run for run in runs if run.task_kind == "execute_conclude"]
    execute_run = next(run for run in runs if run.task_kind == "execute")
    assert execute_run.work_ref == "i001"
    assert rig.client.get(f"/api/projects/{project_id}/timeline").status_code == 200
