"""FGS direct completion and pause are business events, not extra Agent runs."""

import pytest
from dispatcher_contracts import ResultSubmission, canonical_sha256

from cyber_agent.core.runs.repository import get_run, list_runs
from cyber_agent.scenarios.investigation import repository as repo
from tests.integration.test_agent_budgets import latest, start_execute, yield_run
from tests.support import live_call, submit


def test_execute_finishes_without_conclude_and_wakes_decide(investigation_app):
    rig = investigation_app
    project = rig.create()["project"]["id"]
    run = start_execute(rig, project)
    fact = live_call(
        rig, run, "record_fact", {"fact": {"claim": "confirmed evidence"}}
    ).json()["fact"]
    with rig.db.connection() as conn:
        before = repo.scope(conn, project)[1]["frontier_revision"]
        creator = repo.record(conn, repo.intents, project, run.work_ref)[
            "created_by_run_id"
        ]
        assert creator == list_runs(conn, project)[0].run_id
    assert submit(
        rig.app,
        rig.client,
        run,
        "finish_intent",
        {
            "fact_ids": [fact["id"]],
            "summary": "hypothesis tested",
        },
    ).json()["accepted"]
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        assert not any(
            r.task_kind == "execute_conclude" for r in list_runs(conn, project)
        )
        assert len(repo.rows(conn, repo.facts, project)) == 1
        step = repo.record(conn, repo.intents, project, run.work_ref)
        assert step["concluded_at"] is not None
        assert step["execution_json"]["outcome"] == "completed"
        assert repo.scope(conn, project)[1]["frontier_revision"] > before
    decide = latest(rig, project, "decide")
    assert "hypothesis tested" in decide.spec.prompt.text


def test_direct_checkpoint_resumes_from_execute_session(investigation_app):
    rig = investigation_app
    project = rig.create()["project"]["id"]
    run = start_execute(rig, project)
    assert submit(
        rig.app,
        rig.client,
        run,
        "save_checkpoint",
        {
            "summary": "blocked by unavailable service",
            "artifact_paths": ["work/probe.log"],
        },
    ).json()["accepted"]
    decide = latest(rig, project, "decide")
    assert "blocked by unavailable service" in decide.spec.prompt.text
    with rig.db.connection() as conn:
        assert not any(
            r.task_kind == "execute_conclude" for r in list_runs(conn, project)
        )
        assert not repo.rows(conn, repo.facts, project)
    assert (
        live_call(
            rig,
            decide,
            "resume_steps",
            {
                "intent_ids": [run.work_ref],
                "reason": "service recovered",
            },
            "resume-1",
        ).status_code
        == 200
    )
    assert submit(
        rig.app, rig.client, decide, "finish_decide", {"summary": "resumed"}
    ).json()["accepted"]
    resumed = latest(rig, project, "execute")
    assert resumed.spec.resume_session_from == run.run_id
    assert resumed.context["segment"] == 1


def test_finish_rejects_unowned_fact_and_budget_yield_keeps_fallback(investigation_app):
    rig = investigation_app
    project = rig.create()["project"]["id"]
    run = start_execute(rig, project)
    with rig.db.transaction() as conn:
        fact = repo.create_fact(conn, project, {"claim": "someone else's fact"})
    response = submit(
        rig.app,
        rig.client,
        run,
        "finish_intent",
        {
            "fact_ids": [fact["id"]],
            "summary": "not mine",
        },
    )
    assert not response.json()["accepted"]
    yield_run(rig, run)
    conclude = latest(rig, project, "execute_conclude")
    assert conclude.spec.resume_session_from == run.run_id


@pytest.mark.parametrize("include_owned", [False, True])
def test_finish_settles_citations_without_changing_durable_payload(
    investigation_app, include_owned
):
    rig = investigation_app
    project = rig.create()["project"]["id"]
    run = start_execute(rig, project)
    fact = live_call(
        rig, run, "record_fact", {"fact": {"claim": "persisted task evidence"}}
    ).json()["fact"]
    cited = [fact["id"], "f999999"] if include_owned else ["f999999"]
    arguments = {"fact_ids": cited, "summary": "done with saved evidence"}
    original = ResultSubmission(tool_name="finish_intent", arguments=arguments)
    digest = canonical_sha256(original)
    for _ in range(2):
        response = submit(rig.app, rig.client, run, "finish_intent", arguments)
        assert response.status_code == 200, response.text
        assert response.json()["accepted"]
        with rig.db.connection() as conn:
            saved = get_run(conn, run.run_id)
            assert saved.status == "succeeded"
            assert saved.result == original
            assert saved.payload_hash == digest
            assert (
                repo.record(conn, repo.intents, project, run.work_ref)["concluded_at"]
                is not None
            )
            assert len(repo.rows(conn, repo.facts, project)) == 1
