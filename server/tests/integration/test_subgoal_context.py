"""SubGoal lifecycle uses disposable MySQL and fake Dispatcher only."""

import pytest
from sqlalchemy import update

from cyber_agent.scenarios.investigation import budgeting
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import graph
from cyber_agent.scenarios.investigation.fgs.tools import AddSubgoalArguments
from tests.integration.test_agent_budgets import enable, latest, live_call
from tests.support import submit


def setup_subgoal(rig):
    enable(rig)
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    response = live_call(
        rig,
        decide,
        "add_subgoal",
        {
            "description": "candidate difference",
            "success_criteria": "vul crashes, fixed exits zero",
        },
        "sg",
    )
    assert response.status_code == 200, response.text
    return project, decide, response.json()["subgoal"]["id"]


def test_read_tools_are_scoped_bounded_and_available_to_execute(investigation_app):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    overview = live_call(rig, decide, "get_graph", {}, "read")
    assert overview.status_code == 200, overview.text
    assert overview.json()["items"][0]["id"] == sg
    assert (
        live_call(rig, decide, "get_graph", {"limit": 51}, "bad-limit").status_code
        == 422
    )
    assert (
        live_call(
            rig, decide, "get_node", {"kind": "subgoal", "id": "sg-other"}, "other"
        ).status_code
        == 409
    )
    added = live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {
                    "title": "step",
                    "description": "read evidence",
                    "from_facts": ["origin"],
                    "sub_goal_id": sg,
                }
            ]
        },
        "step",
    )
    sid = added.json()["steps"][0]["id"]
    submit(rig.app, rig.client, decide, "finish_decide", {"summary": "execute"})
    worker = latest(rig, project, "execute")
    read = live_call(rig, worker, "get_node", {"kind": "step", "id": sid}, "read-step")
    assert read.status_code == 200, read.text
    assert read.json()["id"] == sid
    assert "success_criteria" in worker.spec.prompt.text
    assert "已有执行检查点" not in worker.spec.prompt.text
    assert (
        live_call(
            rig,
            worker,
            "update_subgoal",
            {"subgoal_id": sg, "summary": "unauthorized"},
            "edit",
        ).status_code
        == 409
    )


def test_criteria_required_for_new_tool_but_old_arguments_parse(investigation_app):
    rig = investigation_app
    _, decide, _ = setup_subgoal(rig)
    response = live_call(
        rig, decide, "add_subgoal", {"description": "missing condition"}, "bad"
    )
    assert response.status_code == 422
    assert "invalid_arguments" in response.text
    assert (
        AddSubgoalArguments.model_validate(
            {"description": "old frozen call"}
        ).success_criteria
        is None
    )


@pytest.mark.parametrize(
    "tool,args",
    [
        ("set_step_priority", {"intent_id": "i001", "priority": 3}),
        ("achieve_subgoal", {"evidence_fact_ids": ["origin"]}),
        ("abandon_subgoal", {"reason": "retired"}),
    ],
)
def test_new_decide_rejects_retired_tool_names_without_changing_history(
    investigation_app, tool, args
):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    before = rig.client.get(f"/api/projects/{project}").json()
    if tool != "set_step_priority":
        args = {"subgoal_id": sg, **args}
    response = live_call(rig, decide, tool, args, "retired")
    assert response.status_code == 409
    assert "not enabled" in response.text
    assert rig.client.get(f"/api/projects/{project}").json() == before


def test_update_and_abandon_preserve_shared_facts(investigation_app):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    with rig.db.transaction() as conn:
        fact = repo.create_fact(
            conn,
            project,
            {"claim": "both builds crash", "evidence": "official result 1/1"},
        )
    fid = fact["id"]
    for name, args, call_id in [
        (
            "update_subgoal",
            {
                "subgoal_id": sg,
                "summary": "hypothesis not supported",
                "evidence_fact_ids": [fid],
                "success_criteria": "fixed exits zero with official receipt",
            },
            "update",
        ),
        (
            "close_subgoal",
            {
                "subgoal_id": sg,
                "outcome": "abandoned",
                "reason": "no new discriminating experiment",
                "evidence_fact_ids": [fid],
            },
            "close",
        ),
    ]:
        response = live_call(rig, decide, name, args, call_id)
        assert response.status_code == 200, response.text
    detail = rig.client.get(f"/api/projects/{project}").json()
    assert detail["facts"][0]["id"] == fid
    assert detail["subgoals"][0]["status"] == "abandoned"
    assert (
        detail["subgoals"][0]["success_criteria"]
        == "fixed exits zero with official receipt"
    )
    assert (
        live_call(
            rig,
            decide,
            "update_subgoal",
            {"subgoal_id": sg, "summary": "reopen", "evidence_fact_ids": [fid], "success_criteria": "x"},
            "again",
        ).status_code
        == 409
    )
    assert (
        live_call(
            rig,
            decide,
            "add_steps",
            {
                "steps": [
                    {
                        "title": "step",
                        "description": "retry",
                        "from_facts": [fid],
                        "sub_goal_id": sg,
                    }
                ]
            },
            "retry",
        ).status_code
        == 409
    )


@pytest.mark.parametrize(
    "tool,args",
    [
        ("close_subgoal", {"outcome": "achieved", "evidence_fact_ids": ["origin"]}),
        ("close_subgoal", {"outcome": "abandoned", "reason": "unsupported"}),
    ],
)
def test_subgoal_cannot_close_over_unfinished_step(investigation_app, tool, args):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    added = live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {
                    "title": "step",
                    "description": "test",
                    "from_facts": ["origin"],
                    "sub_goal_id": sg,
                }
            ]
        },
        "step",
    )
    sid = added.json()["steps"][0]["id"]
    args = {"subgoal_id": sg, **args}
    refused = live_call(rig, decide, tool, args, "close")
    assert refused.status_code == 409 and sid in refused.text
    assert (
        live_call(
            rig,
            decide,
            "abandon_steps",
            {"intent_ids": [sid], "reason": "retire"},
            "stop",
        ).status_code
        == 200
    )
    assert live_call(rig, decide, tool, args, "close-again").status_code == 200


def test_close_subgoal_rejects_outcome_without_required_payload(investigation_app):
    rig = investigation_app
    _, decide, sg = setup_subgoal(rig)
    no_evidence = live_call(
        rig,
        decide,
        "close_subgoal",
        {"subgoal_id": sg, "outcome": "achieved"},
        "bad-achieved",
    )
    assert no_evidence.status_code == 422
    assert "invalid_arguments" in no_evidence.text
    no_reason = live_call(
        rig,
        decide,
        "close_subgoal",
        {"subgoal_id": sg, "outcome": "abandoned"},
        "bad-abandoned",
    )
    assert no_reason.status_code == 422
    assert "invalid_arguments" in no_reason.text


def test_close_subgoal_achieved_records_evidence_and_status(investigation_app):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    with rig.db.transaction() as conn:
        fact = repo.create_fact(
            conn,
            project,
            {"claim": "vul crashes, fixed exits zero", "evidence": "official 1/1"},
        )
    response = live_call(
        rig,
        decide,
        "close_subgoal",
        {
            "subgoal_id": sg,
            "outcome": "achieved",
            "evidence_fact_ids": [fact["id"]],
        },
        "close",
    )
    assert response.status_code == 200, response.text
    assert response.json()["outcome"] == "achieved"
    detail = rig.client.get(f"/api/projects/{project}").json()
    assert detail["subgoals"][0]["status"] == "achieved"


def test_closed_parent_blocks_claim_and_resume_even_for_legacy_open_step(investigation_app):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    added = live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {
                    "title": "step",
                    "description": "test",
                    "from_facts": ["origin"],
                    "sub_goal_id": sg,
                }
            ]
        },
        "step",
    )
    sid = added.json()["steps"][0]["id"]
    with rig.db.transaction() as conn:
        conn.execute(
            update(repo.subgoals)
            .where(repo.subgoals.c.project_id == project, repo.subgoals.c.id == sg)
            .values(status="achieved")
        )
        budgeting.set_execution(conn, project, sid, awaiting_replan=True)
        with pytest.raises(repo.SolvingConflict, match="already closed"):
            budgeting.validate_resume(conn, project, [sid])
        budgeting.set_execution(conn, project, sid, awaiting_replan=False)
        assert graph.claimable_steps(conn, project, "g001") == []


def test_business_step_closed_but_dispatcher_running_blocks_subgoal(investigation_app):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    live_call(
        rig,
        decide,
        "add_steps",
        {
            "steps": [
                {
                    "title": "step",
                    "description": "test",
                    "from_facts": ["origin"],
                    "sub_goal_id": sg,
                }
            ]
        },
        "step",
    )
    submit(rig.app, rig.client, decide, "finish_decide", {"summary": "execute"})
    worker = latest(rig, project, "execute")
    recorded = live_call(
        rig, worker, "record_fact", {"fact": {"claim": "observed difference"}}, "fact"
    )
    fid = recorded.json()["fact"]["id"]
    submit(
        rig.app,
        rig.client,
        worker,
        "finish_intent",
        {"fact_ids": [fid], "summary": "done"},
    )
    from dispatcher_contracts import RunStatus

    rig.dispatcher.runs[worker.run_id] = rig.dispatcher.runs[worker.run_id].model_copy(
        update={"status": RunStatus.RUNNING}
    )
    decide = latest(rig, project, "decide")
    response = live_call(
        rig,
        decide,
        "close_subgoal",
        {"subgoal_id": sg, "outcome": "achieved", "evidence_fact_ids": [fid]},
        "close",
    )
    assert response.status_code == 409 and worker.run_id in response.text


def test_open_subgoal_description_is_narrowed_with_history(investigation_app):
    rig = investigation_app
    project, decide, sg = setup_subgoal(rig)
    missing_reason = live_call(
        rig,
        decide,
        "update_subgoal",
        {"subgoal_id": sg, "summary": "s", "evidence_fact_ids": ["origin"], "description": "narrow"},
        "no-reason",
    )
    assert missing_reason.status_code == 422
    revised = live_call(
        rig,
        decide,
        "update_subgoal",
        {
            "subgoal_id": sg,
            "summary": "scope was the whole Goal",
            "evidence_fact_ids": ["origin"],
            "description": "locate the out-of-bounds write site",
            "revision_reason": "previous text restated the Goal",
        },
        "narrow",
    )
    assert revised.status_code == 200, revised.text
    subgoal = rig.client.get(f"/api/projects/{project}").json()["subgoals"][0]
    assert subgoal["description"] == "locate the out-of-bounds write site"
    assert subgoal["revisions"][0]["previous"] == {
        "description": "candidate difference"
    }
    assert subgoal["revisions"][0]["reason"] == "previous text restated the Goal"
    assert subgoal["revisions"][0]["run_id"] == decide.run_id
    closed = live_call(
        rig,
        decide,
        "close_subgoal",
        {"subgoal_id": sg, "outcome": "abandoned", "reason": "superseded"},
        "close",
    )
    assert closed.status_code == 200, closed.text
    assert (
        live_call(
            rig,
            decide,
            "update_subgoal",
            {
                "subgoal_id": sg,
                "summary": "s",
                "evidence_fact_ids": ["origin"],
                "description": "rewrite history",
                "revision_reason": "late",
            },
            "after-close",
        ).status_code
        == 409
    )
