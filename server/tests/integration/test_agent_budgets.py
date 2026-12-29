"""Disposable MySQL + fake Dispatcher; no real Agent or target traffic."""

from datetime import timedelta

import pytest
from dispatcher_contracts import AgentBudget, BudgetUsage, RunStatus
from sqlalchemy import update

from cyber_agent.core.model_settings import (
    ModelSettingsStore,
    ScenarioAdmission,
    SettingsChange,
)
from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from tests.model_settings_support import directory_example
from tests.support import submit


def enable(rig, *, project_run_limit=None):
    store = ModelSettingsStore(rig.db)
    before = store.get()
    config = before.agent_runtime.model_copy(update={"enabled": True})
    admission = before.admission
    if project_run_limit is not None:
        scenarios = dict(admission.scenarios)
        scenarios["dast"] = ScenarioAdmission(project_run_limit=project_run_limit)
        admission = admission.model_copy(update={"scenarios": scenarios})
    store.apply(
        SettingsChange(
            expected_version=before.version,
            stage_routes=before.stage_routes,
            admission=admission,
            agent_runtime=config,
        ),
        directory_example(),
    )


def latest(rig, project, kind):
    if kind == "decide":
        with rig.db.transaction() as conn:
            conn.execute(
                update(repo.aggregate)
                .where(repo.aggregate.c.project_id == project)
                .values(next_reason_at=utc_now() - timedelta(seconds=1))
            )
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        return [r for r in list_runs(conn, project) if r.task_kind == kind][-1]


def yield_run(rig, run):
    remote = rig.dispatcher.runs[run.run_id]
    usage = BudgetUsage(
        limits=run.spec.execution.agent_budget,
        turns_completed=100,
        elapsed_seconds=1200,
        yield_reason="max_turns",
        settlement=run.spec.execution.settlement,
    )
    rig.dispatcher.runs[run.run_id] = remote.model_copy(
        update={"status": RunStatus.YIELDED, "budget": usage}
    )
    rig.coordinator.sync_run(run.run_id)


def live_call(rig, run, name, arguments, call_id="call_1"):
    return rig.client.post(
        "/internal/dispatcher/tool",
        headers={"Authorization": "Bearer callback"},
        json={
            "run_id": run.run_id,
            "correlation": run.spec.correlation.model_dump(mode="json"),
            "attempt": 1,
            "tool_call_id": call_id,
            "tool_name": name,
            "arguments": arguments,
        },
    )


def start_execute(rig, project, description="recon", call_id="add_1"):
    decide = latest(rig, project, "decide")
    added = live_call(
        rig,
        decide,
        "add_steps",
        {"steps": [{"title": "step", "from_facts": ["origin"], "description": description}]},
        call_id,
    )
    assert added.status_code == 200, added.text
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "queued step"}
    ).json()["accepted"]
    return latest(rig, project, "execute")


def test_new_project_starts_with_decide(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    assert decide.spec.execution.agent_budget == AgentBudget(
        max_seconds=180, max_turns=20
    )
    names = {tool.name for tool in decide.spec.live_tools}
    assert {"add_steps", "abandon_steps", "propose_completion"} <= names
    assert [tool.name for tool in decide.spec.result_tools] == ["finish_decide"]
    with rig.db.connection() as conn:
        assert [r.task_kind for r in list_runs(conn, project)] == ["decide"]


def test_yield_checkpoint_zero_facts_and_explicit_resume(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)
    assert execute.spec.execution.agent_budget == AgentBudget(
        max_seconds=1200, max_turns=100
    )
    yield_run(rig, execute)
    settle = latest(rig, project, "execute_conclude")
    assert settle.spec.resume_session_from == execute.run_id
    assert settle.spec.execution.settlement
    assert submit(
        rig.app,
        rig.client,
        settle,
        "save_checkpoint",
        {
            "summary": "network blocked; no new fact",
            "artifact_paths": ["work/probe.log"],
        },
    ).json()["accepted"]
    reason = latest(rig, project, "decide")
    assert "network blocked" in reason.spec.prompt.text
    with rig.db.connection() as conn:
        assert repo.rows(conn, repo.facts, project) == []
        intent = repo.rows(conn, repo.intents, project)[0]
        assert intent["execution_json"]["awaiting_replan"]
    resumed = live_call(
        rig,
        reason,
        "resume_steps",
        {"intent_ids": [execute.work_ref], "reason": "continue with existing probes"},
        "resume_1",
    )
    assert resumed.status_code == 200, resumed.text
    assert submit(
        rig.app, rig.client, reason, "finish_decide", {"summary": "resumed"}
    ).json()["accepted"]
    follow = latest(rig, project, "execute")
    assert follow.work_ref == execute.work_ref
    assert follow.spec.resume_session_from == settle.run_id
    assert follow.context["segment"] == 1


def test_decide_self_writes_do_not_retrigger_next_decide(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    with rig.db.connection() as conn:
        before = repo.scope(conn, project)[1]["frontier_revision"]
    added = live_call(
        rig,
        decide,
        "add_steps",
        {"steps": [{"title": "step", "from_facts": ["origin"], "description": "one direction"}]},
    )
    assert added.status_code == 200, added.text
    with rig.db.connection() as conn:
        assert repo.scope(conn, project)[1]["frontier_revision"] == before
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "queued"}
    ).json()["accepted"]
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        runs = list_runs(conn, project)
        state = repo.scope(conn, project)[1]
    assert len([r for r in runs if r.task_kind == "decide"]) == 1
    assert any(r.task_kind == "execute" for r in runs)
    assert state["next_reason_at"] > utc_now()


def test_decide_yield_does_not_spawn_a_settlement_run(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    yield_run(rig, decide)
    rig.coordinator.tick()
    with rig.db.transaction() as conn:
        conn.execute(
            update(repo.aggregate)
            .where(repo.aggregate.c.project_id == project)
            .values(next_reason_at=utc_now() - timedelta(seconds=1))
        )
    new_decide = latest(rig, project, "decide")
    assert new_decide.run_id != decide.run_id
    with rig.db.connection() as conn:
        kinds = [r.task_kind for r in list_runs(conn, project)]
    assert "decide_conclude" not in kinds
    assert "reason_conclude" not in kinds


def test_new_projects_use_fgs_without_a_runtime_gate(investigation_app):
    rig = investigation_app
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    assert decide.task_kind == "decide"
    assert {tool.name for tool in decide.spec.result_tools} == {"finish_decide"}


def test_live_fact_and_finish_intent_are_idempotent(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)
    assert {t.name for t in execute.spec.live_tools} >= {
        "record_fact",
        "report_progress",
    }
    first = live_call(
        rig,
        execute,
        "record_fact",
        {"fact": {"claim": "login 500", "evidence": "curl /login"}},
    )
    assert first.status_code == 200, first.text
    fact_id = first.json()["fact"]["id"]
    retry = live_call(
        rig,
        execute,
        "record_fact",
        {"fact": {"claim": "login 500", "evidence": "curl /login"}},
    )
    assert retry.json()["fact"]["id"] == fact_id
    conflict = live_call(
        rig, execute, "record_fact", {"fact": {"claim": "other"}}, call_id="call_1"
    )
    assert conflict.status_code == 409
    live_call(
        rig,
        execute,
        "report_progress",
        {"summary": "waiting on build", "blocked": True},
        call_id="call_3",
    )
    assert submit(
        rig.app,
        rig.client,
        execute,
        "finish_intent",
        {"fact_ids": [fact_id], "summary": "done"},
    ).json()["accepted"]
    with rig.db.connection() as conn:
        assert not [
            r for r in list_runs(conn, project) if r.task_kind == "execute_conclude"
        ]
    with rig.db.connection() as conn:
        claims = [f["claim"] for f in repo.rows(conn, repo.facts, project)]
        assert claims.count("login 500") == 1


def test_decide_runs_record_committed_trigger_sources(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    first = latest(rig, project, "decide")
    assert first.context["trigger_sources"] == [{"kind": "origin", "id": "origin"}]
    execute = start_execute(rig, project)
    fact = live_call(
        rig,
        execute,
        "record_fact",
        {"fact": {"claim": "trigger evidence"}},
        "trig_fact",
    ).json()["fact"]
    assert submit(
        rig.app,
        rig.client,
        execute,
        "finish_intent",
        {"fact_ids": [fact["id"]], "summary": "done"},
    ).json()["accepted"]
    with rig.db.transaction() as conn:
        repo.create_hint(conn, project, "human nudge", "human")
    follow = latest(rig, project, "decide")
    kinds = [(item["kind"], item["id"]) for item in follow.context["trigger_sources"]]
    assert ("fact", fact["id"]) in kinds
    assert ("step", execute.work_ref) in kinds
    assert ("hint", "h001") in kinds
    assert len(kinds) == len(set(kinds))


def test_add_steps_names_unknown_sources_instead_of_opaque_409(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    rejected = live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {
                    "from_facts": ["h001"],
                    "title": "step",
                    "description": "cites a Hint id as evidence",
                }
            ]
        },
        "add_hint_source",
    )
    assert rejected.status_code == 409
    assert "unknown source Fact 'h001'" in rejected.text
    assert "origin" in rejected.text


def test_decide_can_manage_steps_and_subgoals(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    sub = live_call(
        rig,
        decide,
        "add_subgoal",
        {
            "description": "reach auth bypass",
            "success_criteria": "authenticated response",
        },
        "sg_1",
    )
    assert sub.status_code == 200, sub.text
    sub_id = sub.json()["subgoal"]["id"]
    added = live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {
                    "from_facts": ["origin"],
                    "title": "step",
                    "description": "find auth bypass",
                    "priority": 2,
                    "sub_goal_id": sub_id,
                },
                {
                    "from_facts": ["origin"],
                    "title": "step",
                    "description": "later session reuse",
                    "priority": 1,
                },
            ]
        },
        "add_2",
    )
    assert added.status_code == 200, added.text
    low = added.json()["steps"][1]["id"]
    abandoned = live_call(
        rig,
        decide,
        "abandon_steps",
        {"intent_ids": [low], "reason": "covered by first step"},
        "ab_1",
    )
    assert abandoned.status_code == 200, abandoned.text
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "one step"}
    ).json()["accepted"]
    execute = latest(rig, project, "execute")
    assert execute.spec.prompt.text.find("find auth bypass") != -1
    with rig.db.connection() as conn:
        intents = repo.rows(conn, repo.intents, project)
    open_ones = [item for item in intents if item["concluded_at"] is None]
    assert len(open_ones) == 1
    assert open_ones[0]["priority"] == 2


def test_reason_can_steer_an_active_worker(investigation_app):
    rig = investigation_app
    enable(rig, project_run_limit=2)
    project = rig.create()["project"]["id"]
    worker = start_execute(rig, project, description="try admin")
    live_call(
        rig,
        worker,
        "record_fact",
        {"fact": {"claim": "admin login form", "evidence": "GET /admin"}},
        "fact_1",
    )
    with rig.db.transaction() as conn:
        conn.execute(
            update(repo.aggregate)
            .where(repo.aggregate.c.project_id == project)
            .values(next_reason_at=utc_now() - timedelta(days=1))
        )
    reason2 = latest(rig, project, "decide")
    steered = live_call(
        rig,
        reason2,
        "steer_work",
        {
            "run_id": worker.run_id,
            "message": "do not brute force; inspect session cookie",
        },
        call_id="steer_1",
    )
    assert steered.status_code == 200, steered.text
    assert rig.dispatcher.controls[-1][:3] == (
        worker.run_id,
        "steer",
        "do not brute force; inspect session cookie",
    )


def test_capacity_one_does_not_checkpoint_to_make_room_for_decide(investigation_app):
    rig = investigation_app
    enable(rig, project_run_limit=1)
    project = rig.create()["project"]["id"]
    start_execute(rig, project, description="try admin")
    with rig.db.transaction() as conn:
        conn.execute(
            update(repo.aggregate)
            .where(repo.aggregate.c.project_id == project)
            .values(
                frontier_revision=99,
                next_reason_at=utc_now() - timedelta(days=1),
            )
        )
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        decides = [r for r in list_runs(conn, project) if r.task_kind == "decide"]
    assert len(decides) == 1
    assert not getattr(rig.dispatcher, "controls", [])


@pytest.mark.parametrize("key_full", [False, True])
def test_reserved_slot_runs_decide_beside_execute(investigation_app, key_full):
    rig = investigation_app
    enable(rig, project_run_limit=2)
    project = rig.create()["project"]["id"]
    worker = start_execute(rig, project, description="try admin")
    if key_full:
        original_capacity = rig.dispatcher.get_llm_capacity

        def full_capacity():
            snapshot = original_capacity()
            snapshot.effective_available = 0
            for profile in snapshot.profiles:
                profile.effective_available = 0
            return snapshot

        rig.dispatcher.get_llm_capacity = full_capacity
    with rig.db.transaction() as conn:
        conn.execute(
            update(repo.aggregate)
            .where(repo.aggregate.c.project_id == project)
            .values(
                frontier_revision=99,
                next_reason_at=utc_now() - timedelta(days=1),
            )
        )
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        decides = [r for r in list_runs(conn, project) if r.task_kind == "decide"]
    if key_full:
        assert len(decides) == 1
        return
    assert len(decides) == 2
    assert not any(
        item[1] == "checkpoint" for item in getattr(rig.dispatcher, "controls", [])
    )
    assert worker.status != "cancelled"
