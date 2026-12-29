"""bind_finding_traffic can promote a Finding to verified, never demote it."""

import pytest
from sqlalchemy import select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import findings, traffic_evidence
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from tests.finding_support import _run
from tests.finding_support import store as store
from tests.unit.scenarios.test_dast_finding_dedup import report, setup
from tests.unit.scenarios.test_dast_traffic import eid
from tests.unit.scenarios.test_dast_traffic import recorded as recorded


@pytest.fixture
def unverified(store, recorded, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path / "data"))
    with store.begin() as conn:
        project = setup(conn)
        result = findings.record(
            conn, project, _run("execute", "i001"), 1,
            report("f001", verification_status="unverified", verification_note="只看到 200"), binding=DastBinding(),
        )
    return store, project, result["finding_id"]


def status(conn, finding_id):
    return conn.execute(
        select(t.security_findings.c.verification_status, t.security_findings.c.poe_level)
        .where(t.security_findings.c.id == finding_id)
    ).one()


def bind(conn, project, finding_id, role, quote=None, poe=None):
    args = {"finding_id": finding_id, "traffic_refs": [{"traffic_id": eid(2), "role": role}]}
    if quote:
        args.update(evidence_quotes=[{"traffic_id": eid(2), "quote": quote}], poe_level=poe)
    return traffic_evidence.bind_existing(
        conn, project, _run("execute", "i002", run_id="run-2"), args,
    )


def test_proof_traffic_with_matching_quote_upgrades_to_verified(unverified):
    store, project, finding_id = unverified
    with store.begin() as conn:
        receipt = bind(conn, project, finding_id, "proof", '{"id":7,"role":"admin"}', 3)
        assert receipt["upgraded"] is True and receipt["verification_status"] == "verified"
        assert tuple(status(conn, finding_id)) == ("verified", 3)
        # Already verified at this level: nothing changes, nothing is lowered.
        again = bind(conn, project, finding_id, "proof", '{"id":7,"role":"admin"}', 3)
        assert again["upgraded"] is False and tuple(status(conn, finding_id)) == ("verified", 3)


@pytest.mark.parametrize(("role", "quote", "reason"), [
    ("baseline", '{"id":7,"role":"admin"}', "proof 或 verification"),
    ("proof", "this text is not in the response", "逐字命中"),
])
def test_weak_upgrade_is_refused_but_traffic_still_binds(unverified, role, quote, reason):
    store, project, finding_id = unverified
    with store.begin() as conn:
        receipt = bind(conn, project, finding_id, role, quote, 3)
        assert receipt["upgraded"] is False and reason in receipt["upgrade_refused"]
        assert receipt["traffic"][0]["added"] is True
        assert status(conn, finding_id)[0] == "unverified"


def test_quotes_and_poe_level_go_together_and_cite_this_call():
    with pytest.raises(ValueError):
        traffic_evidence.BindFindingTraffic.model_validate({
            "finding_id": 1, "traffic_refs": [{"traffic_id": eid(2), "role": "proof"}],
            "evidence_quotes": [{"traffic_id": eid(2), "quote": "x" * 10}],
        })
    with pytest.raises(ValueError):
        traffic_evidence.BindFindingTraffic.model_validate({
            "finding_id": 1, "traffic_refs": [{"traffic_id": eid(2), "role": "proof"}],
            "evidence_quotes": [{"traffic_id": eid(3), "quote": "x" * 10}], "poe_level": 3,
        })
