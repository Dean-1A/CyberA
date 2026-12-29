"""Publication guards and immutable historical manifests on an isolated store."""

import json

import pytest
from sqlalchemy import func, insert, select

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import digests
from cyber_agent.scenarios.investigation.fgs.context import (
    READ_BYTES,
    nbytes,
)
from cyber_agent.scenarios.investigation.fgs.heat import heat_projection
from tests.unit.scenarios.test_dast_ledger import store as _store_fixture
from tests.unit.scenarios.test_fgs_heat_projection import graph

store = _store_fixture


def test_publish_idempotence_history_ownership_and_reheat_removes_head(
    store, monkeypatch
):
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    monkeypatch.setattr(repo, "detail", lambda *_: detail)
    projection = heat_projection(detail, "g1")
    vid = projection["cold_cards"][0]["version_id"]
    with store.begin() as conn:
        digests.publish(conn, "p1", "g1", projection)
        digests.publish(conn, "p1", "g1", projection)
        assert (
            conn.scalar(
                select(func.count()).select_from(t.investigation_digest_versions)
            )
            == 2
        )
        old = digests.read_version(conn, "p1", "g1", vid)
        assert old["body"]["summary"].startswith("87/87")
        for pid, gid in (("other", "g1"), ("p1", "g2")):
            with pytest.raises(repo.SolvingNotFound):
                digests.read_version(conn, pid, gid, vid)
        detail["intents"][-1]["from_facts"] = ["f294"]
        current = heat_projection(detail, "g1")
        digests.publish(conn, "p1", "g1", current)
        assert (
            conn.scalar(select(func.count()).select_from(t.investigation_digest_heads))
            == 1
        )
        assert digests.read_version(conn, "p1", "g1", vid) == old
        member = digests.member_slice(conn, "p1", "g1", vid, "fact", "f294")
        assert "generation_fragment_and_content_hash" in member["content"]
        with pytest.raises(repo.SolvingNotFound):
            digests.member_slice(conn, "p1", "g1", vid, "fact", "f299")


def test_publish_writes_exactly_the_given_projection_and_drops_other_heads(store):
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    original = heat_projection(detail, "g1")
    assert len(original["cold_cards"]) > 1
    only_first = {**original, "cold_cards": original["cold_cards"][:1]}
    with store.begin() as conn:
        digests.publish(conn, "p1", "g1", original)
        assert conn.scalar(select(func.count()).select_from(t.investigation_digest_heads)) == len(
            original["cold_cards"])
        digests.publish(conn, "p1", "g1", only_first)
        assert conn.scalars(select(t.investigation_digest_heads.c.version_id)).all() == [
            only_first["cold_cards"][0]["version_id"]]
        # Append-only history keeps every version that was ever published.
        assert conn.scalar(select(func.count()).select_from(t.investigation_digest_versions)) == len(
            original["cold_cards"])


def test_schema_version_bump_republishes_the_same_manifest_without_conflict(store, monkeypatch):
    from cyber_agent.scenarios.investigation.fgs import heat

    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    before = heat_projection(detail, "g1")
    monkeypatch.setattr(heat, "HEAT_SCHEMA_VERSION", 2)
    after = heat_projection(detail, "g1")
    assert after["schema_version"] == 2
    assert {c["version_id"] for c in before["cold_cards"]}.isdisjoint(
        c["version_id"] for c in after["cold_cards"])
    with store.begin() as conn:
        digests.publish(conn, "p1", "g1", before)
        digests.publish(conn, "p1", "g1", after)
        digests.publish(conn, "p1", "g1", after)
        versions = conn.execute(select(
            t.investigation_digest_versions.c.version_id, t.investigation_digest_versions.c.schema_version
        )).all()
        assert len(versions) == 2 * len(before["cold_cards"])
        assert {v for _, v in versions} == {1, 2}
        head_ids = set(conn.scalars(select(t.investigation_digest_heads.c.version_id)))
        assert head_ids == {c["version_id"] for c in after["cold_cards"]}
        assert head_ids <= {vid for vid, _ in versions}


def test_version_id_is_unique_per_project_and_never_dangles_from_a_head(store):
    from sqlalchemy.exc import IntegrityError

    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    projection = heat_projection(detail, "g1")
    with store.begin() as conn:
        digests.publish(conn, "p1", "g1", projection)
        stored = {v for v in conn.scalars(select(t.investigation_digest_versions.c.version_id))}
        assert set(conn.scalars(select(t.investigation_digest_heads.c.version_id))) <= stored
    row = {
        "version_id": projection["cold_cards"][0]["version_id"], "project_id": "p1", "goal_id": "g1",
        "branch_key": "x", "schema_version": 1, "body_json": {}, "source_manifest_json": {},
        "created_at": utc_now(),
    }
    with pytest.raises(IntegrityError):
        with store.begin() as conn:
            conn.execute(insert(t.investigation_digest_versions).values(**row))
    with store.begin() as conn:
        conn.execute(insert(t.investigation_digest_versions).values(**{**row, "project_id": "other"}))


def test_cancelled_transaction_publishes_neither_version_nor_head(store):
    detail = graph()
    projection = heat_projection(detail, "g1")
    with pytest.raises(RuntimeError):
        with store.begin() as conn:
            digests.publish(conn, "p1", "g1", projection)
            raise RuntimeError("cancel")
    with store.begin() as conn:
        assert (
            conn.scalar(
                select(func.count()).select_from(t.investigation_digest_versions)
            )
            == 0
        )
        assert (
            conn.scalar(select(func.count()).select_from(t.investigation_digest_heads))
            == 0
        )


def test_historical_version_exposes_immutable_body_manifest_and_external_anchor(store, monkeypatch):
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    detail["intents"][1]["depends_on"] = ["i065"]
    original = "旧观察😀" * 5000
    detail["intents"][0]["execution"]["checkpoint"] = original
    monkeypatch.setattr(repo, "detail", lambda *_: detail)
    projection = heat_projection(detail, "g1")
    card = next(c for c in projection["cold_cards"] if c["branch_key"] == "step:i066")
    with store.begin() as conn:
        digests.publish(conn, "p1", "g1", projection)
        detail["intents"][0]["execution"]["checkpoint"] = "current corrected observation"
        offset, chunks = 0, []
        while True:
            page = digests.member_slice(conn, "p1", "g1", card["version_id"], "step", "i065", offset=offset, limit=12000)
            assert nbytes(page) <= READ_BYTES
            chunks.append(page["content"])
            if page["next_offset"] is None:
                break
            assert page["next_offset"] > offset
            offset = page["next_offset"]
        historical = json.loads("".join(chunks))
        assert historical["historical_member"]["snapshot"]["summary"] == original
        assert historical["historical_digest"]["body"]["summary"].startswith("0/138")
        assert historical["historical_digest"]["source_manifest"]["anchors"][0]["id"] == "i065"
        assert historical["current_state"]["changed"]


def test_publish_does_not_recompute_the_projection(store, monkeypatch):
    from cyber_agent.scenarios.investigation.fgs import heat

    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    projection = heat_projection(detail, "g1")
    monkeypatch.setattr(heat, "heat_projection", lambda *a, **kw: pytest.fail("recomputed"))
    monkeypatch.setattr(repo, "detail", lambda *a, **kw: pytest.fail("detail re-read"))
    with store.begin() as conn:
        digests.publish(conn, "p1", "g1", projection)


def test_publish_writes_each_version_before_its_head_and_never_leaves_a_head_alone(store, monkeypatch):
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    projection = heat_projection(detail, "g1")
    written = []
    real_insert = digests.insert

    def recording_insert(table):
        written.append(table.name)
        return real_insert(table)

    monkeypatch.setattr(digests, "insert", recording_insert)
    with store.begin() as conn:
        digests.publish(conn, "p1", "g1", projection)
        heads = set(conn.scalars(select(t.investigation_digest_heads.c.version_id)))
        versions = set(conn.scalars(select(t.investigation_digest_versions.c.version_id)))
    assert heads and heads <= versions
    # Per card: the version insert precedes the head insert.
    assert written == ["investigation_digest_versions", "investigation_digest_heads"] * len(projection["cold_cards"])


def test_failure_midway_through_publish_rolls_back_versions_and_heads_together(store, monkeypatch):
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    projection = heat_projection(detail, "g1")
    real_insert = digests.insert

    def failing_insert(table):
        if table.name == "investigation_digest_heads":
            raise RuntimeError("head write failed")
        return real_insert(table)

    monkeypatch.setattr(digests, "insert", failing_insert)
    with pytest.raises(RuntimeError, match="head write failed"):
        with store.begin() as conn:
            digests.publish(conn, "p1", "g1", projection)
    with store.begin() as conn:
        assert conn.scalar(select(func.count()).select_from(t.investigation_digest_versions)) == 0
        assert conn.scalar(select(func.count()).select_from(t.investigation_digest_heads)) == 0


def test_project_deletion_removes_digest_heads_before_versions(monkeypatch):
    from unittest.mock import MagicMock

    monkeypatch.setattr(repo, "scope", lambda *a, **kw: (None, {}))
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.assets.service.delete_products", lambda *a: None)
    conn = MagicMock()
    deleted = []
    monkeypatch.setattr(repo, "delete", lambda table: deleted.append(table.name) or MagicMock())
    repo.delete_project(conn, "p1")
    assert deleted.index("investigation_digest_heads") < deleted.index("investigation_digest_versions")


def test_read_version_of_a_head_whose_version_row_is_missing_is_not_found(store):
    with store.begin() as conn:
        conn.execute(t.investigation_digest_heads.insert().values(
            project_id="p1", goal_id="g1", branch_key="step:i1", version_id="0" * 64))
        head = conn.execute(select(t.investigation_digest_heads)).mappings().one()
        with pytest.raises(repo.SolvingNotFound):
            digests.read_version(conn, "p1", "g1", head["version_id"])
        with pytest.raises(repo.SolvingNotFound):
            digests.member_slice(conn, "p1", "g1", head["version_id"], "fact", "f001")
