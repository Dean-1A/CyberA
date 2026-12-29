"""Recorded bodies say whether they are whole: streamed prefixes and quota
evictions are reported, never paged forever or bound silently."""

import dataclasses
import sqlite3

import pytest
from sqlalchemy import select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import findings, traffic, traffic_evidence
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from tests.finding_support import _run
from tests.finding_support import store as store
from tests.unit.scenarios.test_dast_finding_dedup import report, setup
from tests.unit.scenarios.test_dast_traffic import A, eid, exchange
from tests.unit.scenarios.test_dast_traffic import store as gateway

PREFIX = b"BEGIN " + b"x" * (300 * 1024)  # spills to a blob
TOTAL = 50 * 1024 * 1024


@pytest.fixture
def recorded(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    writer = gateway.TrafficStore(tmp_path, max_project_blob_bytes=0)
    streamed = dataclasses.replace(
        exchange(1, "https://app.test/dump.sql", resp=PREFIX, resp_type="text/plain"),
        resp_state="truncated", resp_total=TOTAL,
    )
    writer.write(A, [streamed, exchange(2, "https://app.test/small", resp=b"whole body")])
    writer.close()
    return tmp_path


def test_streamed_prefix_is_readable_up_to_what_was_kept(recorded):
    item = traffic.exchange(A, eid(1), full=True)
    assert (item["resp_state"], item["resp_len"], item["resp_stored"]) == ("truncated", TOTAL, len(PREFIX))
    assert item["resp_body"] == PREFIX  # a prefix hash-checks fine; it is not "corrupted"
    assert "只录制了前" in traffic.get(A, eid(1))["response"]

    last = traffic.blob(A, eid(1), "response", len(PREFIX) - 10, 8192)
    assert last["content"] == "x" * 10 and "next_offset" not in last
    assert last["complete"] is False and last["readable"] == len(PREFIX)
    beyond = traffic.blob(A, eid(1), "response", len(PREFIX), 8192)
    assert beyond["content"] == "" and "next_offset" not in beyond and "未录制" in beyond["message"]

    whole = traffic.blob(A, eid(2), "response", 0, 8192)
    assert whole["content"] == "whole body" and "complete" not in whole


def test_eviction_is_marked_and_paging_ends(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    writer = gateway.TrafficStore(tmp_path, max_project_blob_bytes=350 * 1024)
    writer.write(A, [exchange(1, "https://app.test/old", resp=b"A" * (300 * 1024), resp_type="text/plain")])
    writer.write(A, [exchange(2, "https://app.test/new", resp=b"B" * (300 * 1024), resp_type="text/plain")])
    writer.close()
    item = traffic.exchange(A, eid(1), full=True)
    assert item["resp_state"] == "evicted" and item["resp_stored"] == gateway.BLOB_PREVIEW
    offset, pages = 0, 0
    while True:  # Used to return the same offset forever.
        page = traffic.blob(A, eid(1), "response", offset, 8192)
        pages += 1
        if "next_offset" not in page:
            break
        offset = page["next_offset"]
    assert pages <= 2 and "配额" in page["message"]
    assert traffic.exchange(A, eid(2))["resp_state"] == "complete"


def test_legacy_store_without_state_columns(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    writer = gateway.TrafficStore(tmp_path)
    writer.write(A, [exchange(1, "https://app.test/x", resp=b"preview")])
    writer.close()
    index = tmp_path / A / "index.sqlite"
    conn = sqlite3.connect(index)
    conn.execute("ALTER TABLE exchange_bodies DROP COLUMN resp_state")
    conn.execute("ALTER TABLE exchange_bodies DROP COLUMN req_state")
    conn.execute("UPDATE exchanges SET resp_len = 999999")  # a blob evicted before states existed
    conn.commit()
    conn.close()
    assert traffic.exchange(A, eid(1))["resp_state"] == "evicted"
    reopened = gateway.TrafficStore(tmp_path)  # the gateway adds the columns back
    reopened.write(A, [exchange(2, "https://app.test/y", resp=b"y")])
    reopened.close()
    assert traffic.exchange(A, eid(2))["resp_state"] == "complete"


def test_binding_an_incomplete_body_says_so(recorded, store, tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path / "data"))
    with store.begin() as conn:
        project = setup(conn)
        finding_id = findings.record(
            conn, project, _run("execute", "i001"), 1,
            report("f001", verification_status="unverified", verification_note="n"), binding=DastBinding(),
        )["finding_id"]
        receipt = traffic_evidence.bind_existing(conn, project, _run("execute", "i002", run_id="r2"), {
            "finding_id": finding_id,
            "traffic_refs": [{"traffic_id": eid(1), "role": "proof", "note": "n" * 1000}],
        })
        gaps = receipt["traffic"][0]["incomplete"]
        assert len(gaps) == 1 and "只录制了前" in gaps[0]
        row = conn.execute(
            select(t.investigation_finding_traffic.c.evidence_note,
                   t.investigation_finding_traffic.c.response_bytes)
            .where(t.investigation_finding_traffic.c.finding_id == finding_id)
        ).one()
        assert len(row.evidence_note) <= 1000 and "快照不完整" in row.evidence_note
        assert row.response_bytes == len(PREFIX)


def test_tampered_blob_is_still_refused(recorded):
    item = traffic.exchange(A, eid(1))
    path = traffic.project_dir(A) / "blobs" / item["resp_blob"][:2] / item["resp_blob"]
    path.write_bytes(b"tampered")
    with pytest.raises(repo.SolvingConflict, match="损坏"):
        traffic.exchange(A, eid(1), full=True)


def test_streamed_upload_keeps_its_request_prefix_and_total(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    writer = gateway.TrafficStore(tmp_path, max_project_blob_bytes=0)
    upload = dataclasses.replace(
        exchange(3, "https://app.test/upload", method="POST", req=PREFIX),
        req_state="truncated", req_total=TOTAL,
    )
    writer.write(A, [upload])
    writer.close()
    item = traffic.exchange(A, eid(3), full=True)
    assert (item["req_state"], item["req_len"], item["req_stored"]) == ("truncated", TOTAL, len(PREFIX))
    assert item["resp_state"] == "complete"
    assert "只录制了前" in traffic.get(A, eid(3))["request"]


def test_known_ids_reports_only_recorded_exchanges(recorded):
    assert traffic.known_ids(A, [eid(1), eid(2), "17000000-deadbeef"]) == {eid(1), eid(2)}
    assert traffic.known_ids("proj_" + "f" * 32, [eid(1)]) == set()
    assert traffic.known_ids(A, []) == set()
