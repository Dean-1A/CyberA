"""Recorded traffic becomes immutable Finding evidence: reference, read, export."""

import shutil
from types import SimpleNamespace

import pytest
from sqlalchemy import delete, func, select

from cyber_agent.core.projects.models import new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import findings, traffic_evidence
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.live_tools import record_fact
from cyber_agent.scenarios.investigation.models import FactInput
from tests.binding_support import project_stub
from tests.unit.scenarios.test_dast_traffic import eid, exchange, store

BIG = b"secret-row," * 30_000  # Spills to a gateway blob.


def payload(**extra):
    return {
        **dict(
            report_ref="idor", title="Other users' orders are readable",
            threat_class="authorization", cwe_ids=["CWE-639"], severity="high",
            location="/api/orders/{id}",
            target_revision="fixture", mechanism="order lookup ignores the owner",
            preconditions="any account", poe_level=3, verification_status="unverified",
            verification_note="reads one foreign order; bulk access not tried",
            reproduction_steps=["log in as B", "GET /api/orders/7"],
        ),
        **extra,
    }


@pytest.fixture
def world(core_database, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path / "traffic"))
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path / "data"))
    with core_database.transaction() as conn:
        project = project_stub(id=new_project_id(), project_type="dast", execution_seconds=60)
        insert_project(conn, project)
        repo.create_project(conn, project, {"origin": "fixture shop", "goal": "find IDOR"})
        step = repo.create_intent(conn, project.id, ["origin"], "test order access", "test")
        fact = record_fact(conn, project.id, step["id"],
                           FactInput(claim="B reads A's order", evidence="GET /api/orders/7 -> 200"))
    writer = store.TrafficStore(tmp_path / "traffic")
    writer.write(project.id, [
        exchange(1, "https://shop.test/api/orders/3", resp=b'{"owner":"B"}'),
        exchange(2, "https://shop.test/api/orders/7", resp=b'{"owner":"A","card":"4111"}'),
        exchange(3, "https://shop.test/export", resp=BIG, resp_type="text/csv"),
    ])
    writer.close()
    run = SimpleNamespace(work_ref=step["id"], run_id=project.id + "/execute",
                          context={"goal_id": step["goal_id"]})
    yield SimpleNamespace(db=core_database, project=project, run=run, fact=fact,
                          traffic=tmp_path / "traffic" / project.id)
    # The shared schema database must not keep an active project for later tests.
    with core_database.transaction() as conn:
        repo.delete_project(conn, project.id)
        conn.execute(delete(t.projects).where(t.projects.c.id == project.id))


def count(conn, table, project_id):
    return conn.scalar(select(func.count()).select_from(table).where(
        table.c.project_id == project_id))


def test_report_binds_snapshots_that_outlive_the_recording(world):
    p, run = world.project, world.run
    refs = [{"traffic_id": eid(2), "role": "proof", "note": "B 读到 A 的订单"},
            {"traffic_id": eid(1), "role": "baseline"}]
    with world.db.transaction() as conn:
        proof = dict(
            verification_status="verified", verification_note=None,
            evidence_quotes=[{"source": "traffic", "ref": eid(2),
                              "quote": '{"owner":"A","card":"4111"}'}],
        )
        result = findings.record(conn, p, run, 1, payload(fact_ids=[world.fact["id"]],
                                                          traffic_refs=refs, **proof), binding=DastBinding())
        fid = result["finding_id"]
        assert result["verification_status"] == "verified"
        assert [(b["traffic_id"], b["position"], b["role"]) for b in result["traffic"]] == [
            (eid(2), 1, "proof"), (eid(1), 2, "baseline")]
        # A replay returns the stored report without binding again.
        again = findings.record(conn, p, run, 1, payload(fact_ids=[world.fact["id"]],
                                                         traffic_refs=refs, **proof), binding=DastBinding())
        assert again["finding_id"] == fid and "traffic" not in again
        bound = traffic_evidence.bind_existing(conn, p, run, {
            "finding_id": fid,
            "traffic_refs": [{"traffic_id": eid(3), "role": "supporting", "note": "导出"},
                             {"traffic_id": eid(2), "role": "supporting", "note": "ignored"}]},
            binding=DastBinding())
        assert bound["traffic"] == [
            {"traffic_id": eid(3), "added": True, "position": 3, "role": "supporting"},
            {"traffic_id": eid(2), "added": False}]

    shutil.rmtree(world.traffic)  # The project's recording is cleaned up.
    with world.db.connection() as conn:
        evidence = findings.detail(conn, p.id, fid)["traffic_evidence"]
        assert [(e["position"], e["traffic_id"], e["role"], e["note"]) for e in evidence] == [
            (1, eid(2), "proof", "B 读到 A 的订单"), (2, eid(1), "baseline", ""),
            (3, eid(3), "supporting", "导出")]
        assert evidence[0]["response"].endswith('\n\n{"owner":"A","card":"4111"}')
        assert evidence[2]["response_truncated"] and "secret-row" in evidence[2]["response"]
        files = dict(traffic_evidence.export_files(conn, p.id))
    root = f"evidence/{fid}/"
    assert sorted(files) == sorted(f"{root}{n}/{side}.http" for n in (1, 2, 3)
                                   for side in ("request", "response"))
    assert files[root + "1/request.http"].startswith(b"GET /api/orders/7 HTTP/1.1\nHost: shop.test\n")
    assert files[root + "3/response.http"].endswith(b"\n\n" + BIG)

    # Tampering is detected on read: export fails, the page names the damage.
    with world.db.connection() as conn:
        digest = traffic_evidence.rows(conn, p.id, fid)[2]["response_sha256"]
    blob = traffic_evidence.evidence_dir(p.id) / digest[:2] / digest
    blob.write_bytes(BIG[:-1] + b"!")
    with world.db.connection() as conn:
        with pytest.raises(repo.SolvingConflict, match="校验失败"):
            list(traffic_evidence.export_files(conn, p.id))
        damaged = findings.detail(conn, p.id, fid)["traffic_evidence"][2]
        assert damaged["error"] == "流量证据正文校验失败" and damaged["response"] is None


def test_one_invalid_reference_rolls_back_the_whole_report(world):
    p, run = world.project, world.run
    refs = [{"traffic_id": eid(1)}, {"traffic_id": "1700000099-deadbeef"}]
    with pytest.raises(repo.SolvingConflict, match="没有流量记录"):
        with world.db.transaction() as conn:
            findings.record(conn, p, run, 1, payload(fact_ids=[world.fact["id"]],
                                                     traffic_refs=refs), binding=DastBinding())
    with world.db.connection() as conn:
        assert count(conn, t.security_findings, p.id) == 0
        assert count(conn, t.investigation_finding_occurrences, p.id) == 0
        assert count(conn, t.investigation_finding_traffic, p.id) == 0
    with world.db.transaction() as conn:
        fid = findings.record(conn, p, run, 1, payload(fact_ids=[world.fact["id"]]), binding=DastBinding())["finding_id"]
    with pytest.raises(repo.SolvingConflict):
        with world.db.transaction() as conn:
            traffic_evidence.bind_existing(
                conn, p, run, {"finding_id": fid, "traffic_refs": refs}, binding=DastBinding())
    with world.db.connection() as conn:
        assert count(conn, t.investigation_finding_traffic, p.id) == 0
        with pytest.raises(repo.SolvingConflict, match="没有 Finding"):
            traffic_evidence.bind_existing(conn, p, run, {
                "finding_id": fid + 1000, "traffic_refs": [{"traffic_id": eid(1)}]},
                binding=DastBinding())
