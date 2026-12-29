import json
from types import SimpleNamespace

import pytest

from cyber_agent.core.projects.models import new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.scenarios.investigation import findings
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs import context, graph, pages
from cyber_agent.scenarios.investigation.live_tools import record_fact
from cyber_agent.scenarios.investigation.models import FactInput
from tests.binding_support import project_stub


def seed_report(conn):
    p = project_stub(id=new_project_id(), project_type="dast", execution_seconds=60)
    insert_project(conn, p)
    repo.create_project(
        conn, p, {"origin": "fixture application", "goal": "verify private access"}
    )
    original = repo.create_intent(
        conn, p.id, ["origin"], "test issued application token", "test"
    )
    f = record_fact(
        conn,
        p.id,
        original["id"],
        FactInput(claim="metadata accessible", evidence="元😀" * 1400),
    )
    run = SimpleNamespace(
        work_ref=original["id"],
        run_id=p.id + "/execute",
        context={"goal_id": original["goal_id"]},
    )
    payload = dict(
        report_ref="app",
        title="Application token issued",
        threat_class="authorization",
        cwe_ids=["CWE-798"],
        severity="low",
        location="/metadata",
        target_revision="fixture",
        mechanism="embedded public credential issues an application token",
        preconditions="token issued",
        poe_level=1,
        verification_status="unverified",
        verification_note="Only application metadata observed",
        reproduction_steps=["request metadata"],
        fact_ids=[f["id"]],
    )
    fid = findings.record(conn, p, run, 1, payload, binding=DastBinding())["finding_id"]
    return p, original, f, run, payload, fid


def test_followup_preserves_original_evidence_and_goal_membership(
    core_database, monkeypatch
):
    with core_database.transaction() as conn:
        p, original, f, run, payload, fid = seed_report(conn)
        q = {
            "description": "Can the application read the unshared test record?",
            "from_facts": [f["id"]],
            "followup_finding_id": fid,
        }

        def add(item):
            return graph.add_steps(
                conn, p.id, "decide", [item], created_by_run_id=run.run_id
            )[0]

        step = add(q)
        assert add(q)["id"] == step["id"]
        with pytest.raises(repo.SolvingConflict):
            add({**q, "from_facts": ["origin"]})
        with pytest.raises(repo.SolvingConflict):
            findings.followup_source(conn, p.id, "other-goal", fid)
        with pytest.raises(repo.SolvingNotFound):
            findings.report_slice(
                conn, new_project_id(), original["goal_id"], fid, 0, 30
            )
        new = record_fact(
            conn,
            p.id,
            step["id"],
            FactInput(claim="private record rejected", evidence="both 403"),
        )
        detail = findings.detail(conn, p.id, fid)
        assert detail["followup_steps"][0]["fact_ids"] == [new["id"]]
        pos = 0
        chunks = []
        while pos is not None:
            part = findings.report_slice(conn, p.id, original["goal_id"], fid, pos, 219)
            chunks.append(part["content"])
            pos = part["next_offset"]
        assert json.loads("".join(chunks))["fact_ids"] == [f["id"]]
        reports = findings.wake_reports(conn, p.id, original["goal_id"], [fid])
        page = {
            "wake": [
                {
                    "kind": "finding",
                    "id": str(fid),
                    "finding_id": fid,
                    "step_id": original["id"],
                }
            ]
        }
        minimal = context.nbytes(page)
        pages.add_finding_verification(page, reports, minimal)
        assert context.nbytes(page) == minimal
        assert "verification_note" not in page["wake"][0]
        pages.add_finding_verification(page, reports)
        assert page["wake"][0]["verification_note"] == payload["verification_note"]
        assert page["wake"][0]["verification_status"] == "unverified"
        assert page["wake"][0]["poe_level"] == 1
        run.work_ref = step["id"]
        enriched = {
            **payload,
            "report_ref": "control",
            "fact_ids": [new["id"]],
            "verification_note": "Private record denied for anonymous and application",
        }
        assert findings.record(conn, p, run, 1, enriched, binding=DastBinding())["finding_id"] == fid
        independent = {
            **enriched,
            "report_ref": "independent",
            # Same asset, another weakness: a separate fingerprint, not a followup.
            "cwe_ids": ["CWE-200"],
            "mechanism": "different mechanism",
        }
        separate_id = findings.record(conn, p, run, 1, independent, binding=DastBinding())["finding_id"]
        assert separate_id != fid
        from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

        scene = InvestigationScenario(core_database, SimpleNamespace(), DastBinding())
        monkeypatch.setattr(scene, "execution_budget", lambda conn: 60)
        assert scene.expire_project(conn, p)
        handoff = repo.detail(conn, p.id)["deadline_summary"]
        assert {f["id"] for f in handoff["findings"]} == {fid, separate_id}
        unfinished = next(
            s for s in handoff["unfinished_steps"] if s["id"] == step["id"]
        )
        assert new["id"] in unfinished["produced"]
        conn.rollback()


def test_two_decisions_racing_for_one_comparison_create_one_step(core_database):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from sqlalchemy import delete

    from cyber_agent.persistence.tables import projects

    with core_database.transaction() as conn:
        p, original, evidence, _, _, fid = seed_report(conn)
    barrier = Barrier(2)

    def dispatch(owner):
        with core_database.transaction() as conn:
            barrier.wait(timeout=5)
            result = graph.add_steps(
                conn,
                p.id,
                owner,
                [
                    {
                        "description": "read the same private record with the application identity",
                        "from_facts": [evidence["id"]],
                        "followup_finding_id": fid,
                    }
                ],
                created_by_run_id=owner,
            )
            return result[0]["id"]

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            ids = list(pool.map(dispatch, ["decide-A", "decide-B"]))
        assert ids[0] == ids[1]
        with core_database.connection() as conn:
            assert [s["step_id"] for s in findings.followup_steps(conn, p.id, fid)] == [
                ids[0]
            ]
    finally:
        with core_database.transaction() as conn:
            repo.delete_project(conn, p.id)
            conn.execute(delete(projects).where(projects.c.id == p.id))
