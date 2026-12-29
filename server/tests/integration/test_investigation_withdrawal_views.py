"""Fact withdrawal, working-view composition and finding wake (disposable MySQL)."""

import json

from cyber_agent.core.projects.models import ProjectType
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import context as fgs_context
from tests.integration.test_agent_budgets import (
    enable,
    latest,
    live_call,
    start_execute,
)
from tests.support import submit


def record(rig, run, claim, call_id, evidence="curl /login"):
    result = live_call(
        rig,
        run,
        "record_fact",
        {"fact": {"claim": claim, "evidence": evidence}},
        call_id,
    )
    assert result.status_code == 200, result.text
    return result.json()["fact"]


def live_claims(rig, decide, call_id):
    response = live_call(rig, decide, "get_graph", {}, call_id)
    assert response.status_code == 200, response.text
    view = response.json()
    return [item.get("claim") for item in view["items"] if item.get("kind") == "fact"]


def test_a_step_correcting_its_own_fact_withdraws_the_wrong_version(investigation_app):
    rig = investigation_app
    enable(rig, project_run_limit=2)  # Decide must run beside the open Execute
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)
    wrong = record(rig, execute, "9/12 read-only GETs return data", "fc_1")

    corrected = live_call(
        rig,
        execute,
        "record_fact",
        {
            "fact": {
                "claim": "10/17 read-only GETs return data",
                "evidence": "GET log",
            },
            "corrects": [wrong["id"]],
        },
        "fc_2",
    )
    assert corrected.status_code == 200, corrected.text
    receipt = corrected.json()
    assert [item["id"] for item in receipt["withdrawn"]] == [wrong["id"]]

    decide = latest(rig, project, "decide")
    claims = live_claims(rig, decide, "fc_graph_1")
    assert wrong["claim"] not in claims and receipt["fact"]["claim"] in claims
    node = live_call(
        rig, decide, "get_node", {"kind": "fact", "id": wrong["id"]}, "fc_node_1"
    ).json()
    assert json.loads(node["content"])["withdrawn_reason"] == (
        f"由 {receipt['fact']['id']} 更正"
    )

    # Only this Step's own Facts: anything else leaves the board untouched.
    refused = live_call(
        rig,
        execute,
        "record_fact",
        {
            "fact": {"claim": "origin was wrong", "evidence": "x"},
            "corrects": ["origin"],
        },
        "fc_3",
    )
    assert refused.status_code == 409
    assert refused.json()["error"]["message"].startswith("nothing was recorded")
    assert "origin was wrong" not in live_claims(rig, decide, "fc_graph_2")


def test_withdraw_facts_retires_from_planning_but_keeps_history(investigation_app):
    rig = investigation_app
    enable(rig, project_run_limit=2)  # Decide must run beside the open Execute
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)  # i001 stays open while we inspect
    fact = record(rig, execute, "captcha blocks login", "wf_1")
    keep = record(rig, execute, "captcha is 4 digits", "wf_2")
    decide = latest(rig, project, "decide")

    claims = live_claims(rig, decide, "wf_graph_1")
    assert fact["claim"] in claims and keep["claim"] in claims

    withdrawn = live_call(
        rig,
        decide,
        "withdraw_facts",
        {"fact_ids": [fact["id"]], "reason": "refuted by digit-only evidence"},
        "wf_3",
    )
    assert withdrawn.status_code == 200, withdrawn.text
    assert withdrawn.json()["withdrawn"][0]["id"] == fact["id"]

    # Retired facts leave the default planning view but stay readable.
    claims = live_claims(rig, decide, "wf_graph_2")
    assert fact["claim"] not in claims and keep["claim"] in claims
    node = live_call(
        rig,
        decide,
        "get_node",
        {"kind": "fact", "id": fact["id"]},
        "wf_node_1",
    ).json()
    body = json.loads(node["content"])
    assert body["withdrawn_at"] and "refuted" in body["withdrawn_reason"]

    # And can no longer be cited as new evidence.
    blocked = live_call(
        rig,
        decide,
        "add_steps",
        {"steps": [{"title": "step", "from_facts": [fact["id"]], "description": "retry login"}]},
        "wf_4",
    )
    assert blocked.status_code == 409
    assert "withdrawn" in blocked.json()["error"]["message"]

    assert submit(
        rig.app,
        rig.client,
        execute,
        "finish_intent",
        {"fact_ids": [keep["id"]], "summary": "done"},
    ).json()["accepted"]
    with rig.db.connection() as conn:
        rows = repo.rows(conn, repo.facts, project)
        assert len(rows) == 2  # history kept, no deletion
        assert repo.rows(conn, repo.edges, project)  # historical edges kept


def test_withdraw_facts_invariants(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)
    fact = record(rig, execute, "open step product", "wi_1")
    assert submit(
        rig.app,
        rig.client,
        execute,
        "finish_intent",
        {"fact_ids": [fact["id"]], "summary": "done"},
    ).json()["accepted"]

    decide = latest(rig, project, "decide")
    added = live_call(
        rig,
        decide,
        "add_steps",
        {"steps": [{"title": "step", "from_facts": [fact["id"]], "description": "consume fact"}]},
        "wi_2",
    )
    assert added.status_code == 200, added.text
    step_id = added.json()["steps"][0]["id"]

    blocked = live_call(
        rig,
        decide,
        "withdraw_facts",
        {"fact_ids": [fact["id"]], "reason": "still cited"},
        "wi_3",
    )
    assert blocked.status_code == 409
    assert "open Steps" in blocked.json()["error"]["message"]

    origin = live_call(
        rig,
        decide,
        "withdraw_facts",
        {"fact_ids": ["origin"], "reason": "never allowed"},
        "wi_4",
    )
    assert origin.status_code == 409
    unknown = live_call(
        rig,
        decide,
        "withdraw_facts",
        {"fact_ids": ["f999"], "reason": "missing"},
        "wi_5",
    )
    assert unknown.status_code == 409

    # Abandon the citing Step first, then withdrawal succeeds; repeat conflicts.
    abandoned = live_call(
        rig,
        decide,
        "abandon_steps",
        {"intent_ids": [step_id], "reason": "no longer needed"},
        "wi_6",
    )
    assert abandoned.status_code == 200, abandoned.text
    done = live_call(
        rig,
        decide,
        "withdraw_facts",
        {"fact_ids": [fact["id"]], "reason": "retired now"},
        "wi_7",
    )
    assert done.status_code == 200, done.text
    repeat = live_call(
        rig,
        decide,
        "withdraw_facts",
        {"fact_ids": [fact["id"]], "reason": "again"},
        "wi_8",
    )
    assert repeat.status_code == 409
    assert "already withdrawn" in repeat.json()["error"]["message"]


def test_record_fact_after_withdrawal_gets_fresh_identity(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)
    first = record(rig, execute, "same claim", "rw_1", evidence="same evidence")
    assert submit(
        rig.app,
        rig.client,
        execute,
        "finish_intent",
        {"fact_ids": [first["id"]], "summary": "done"},
    ).json()["accepted"]
    decide = latest(rig, project, "decide")
    assert (
        live_call(
            rig,
            decide,
            "withdraw_facts",
            {"fact_ids": [first["id"]], "reason": "superseded"},
            "rw_2",
        ).status_code
        == 200
    )
    execute2 = start_execute(rig, project, description="re-verify", call_id="rw_add")
    again = record(rig, execute2, "same claim", "rw_3", evidence="same evidence")
    assert again["id"] != first["id"]
    with rig.db.connection() as conn:
        rows = repo.rows(conn, repo.facts, project)
        assert [r["withdrawn_at"] is None for r in rows] == [False, True]


def test_decide_spec_swaps_priority_tool_for_withdrawal(investigation_app):
    rig = investigation_app
    enable(rig)
    project = rig.create()["project"]["id"]
    decide = latest(rig, project, "decide")
    names = [tool.name for tool in decide.spec.live_tools]
    assert "withdraw_facts" in names
    assert "set_step_priority" not in names
    # The shared FGS Decide toolset stays bounded; the scene adds its own tools.
    binding = rig.app.state.services.scenarios.get(ProjectType.DAST).binding
    scene = {tool["name"] for tool in binding.live_tool_specs("decide")}
    assert len([name for name in names if name not in scene]) <= 16
    assert len(set(names)) == len(names)


def test_products_slice_without_capabilities_is_none(investigation_app):
    assert fgs_context.products_slice(None, "proj", "g001", set()) is None
