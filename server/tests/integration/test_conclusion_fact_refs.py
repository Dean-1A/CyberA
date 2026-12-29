"""Invalid conclusion references never lock the durable callback identity."""

import pytest

from cyber_agent.core.runs.repository import get_run
from cyber_agent.scenarios.investigation import repository as repo
from tests.integration.test_agent_budgets import latest, start_execute, yield_run
from tests.support import submit


@pytest.mark.parametrize(
    "refs",
    [
        {"asset_ids": ["/home/user/target/out/mruby_proto_fuzzer"]},
        {"asset_ids": ["foreign-asset"]},
        {"asset_ids": ["a1", "a1"]},
        {"observation_ids": ["foreign-observation"]},
        {"observation_ids": ["o1", "o1"]},
    ],
)
def test_conclusion_reference_rejection_can_be_repaired(investigation_app, refs):
    rig = investigation_app
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)
    yield_run(rig, execute)
    settle = latest(rig, project, "execute_conclude")
    with rig.db.connection() as conn:
        before = repo.scope(conn, project)[1]["frontier_revision"]

    rejected = submit(
        rig.app,
        rig.client,
        settle,
        "conclude_intent",
        {"fact": {"claim": "Checkpoint", **refs}},
    )
    assert rejected.status_code == 200, rejected.text
    ack = rejected.json()
    assert ack["accepted"] is False and ack["repairable"] is True
    with rig.db.connection() as conn:
        current = get_run(conn, settle.run_id)
        assert current.submission_id is None
        assert current.result is None
        assert current.status != "result_committing"
        assert repo.rows(conn, repo.facts, project) == []
        assert repo.scope(conn, project)[1]["frontier_revision"] == before

    repaired = submit(
        rig.app,
        rig.client,
        settle,
        "conclude_intent",
        {"fact": {"claim": "Checkpoint", "artifacts": ["work/probe.log"]}},
        submission_id="repaired-conclusion",
    )
    assert repaired.status_code == 200, repaired.text
    assert repaired.json()["accepted"] is True
    with rig.db.connection() as conn:
        assert get_run(conn, settle.run_id).status == "succeeded"
        assert len(repo.rows(conn, repo.facts, project)) == 1
