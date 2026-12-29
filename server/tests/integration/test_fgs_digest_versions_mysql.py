"""Real MySQL project-lock publication, cancellation and evidence-version guards."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import func, select

from cyber_agent.core.projects.repository import insert_project
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import digests, graph
from cyber_agent.scenarios.investigation.fgs.context import summary_basis_status
from cyber_agent.scenarios.investigation.fgs.heat import heat_projection
from tests.binding_support import project_stub
from tests.integration.test_dast_deadline import owner_id as _owner_id_fixture

owner_id = _owner_id_fixture


@pytest.fixture
def cold_branch(core_database, owner_id):
    project = project_stub(id=owner_id(), project_type="dast")
    with core_database.transaction() as conn:
        insert_project(conn, project)
        repo.create_project(
            conn,
            project,
            {"origin": "isolated fixture", "goal": "same-identity access control"},
        )
        fact = repo.create_fact(
            conn,
            project.id,
            {
                "claim": "87/87 valid anonymous controls; authenticated ownership remains untested"
            },
        )
        step = repo.create_intent(
            conn,
            project.id,
            ["origin"],
            "anonymous controls",
            "test",
            target=fact["id"],
        )
        detail = repo.detail(conn, project.id)
        projection = heat_projection(detail, detail["active_goal_id"])
    return project.id, detail["active_goal_id"], step["id"], fact["id"], projection


def counts(conn, project_id):
    return tuple(
        conn.scalar(
            select(func.count())
            .select_from(table)
            .where(table.c.project_id == project_id)
        )
        for table in (t.investigation_digest_versions, t.investigation_digest_heads)
    )


def test_two_mysql_publishers_serialize_and_retry_one_version(
    core_database, cold_branch
):
    pid, gid, _, _, projection = cold_branch
    ready = Barrier(2)

    def publish():
        with core_database.transaction() as conn:
            ready.wait(timeout=5)
            return digests.publish(conn, pid, gid, projection)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: publish(), range(2)))
    assert results == [None, None]
    with core_database.connection() as conn:
        assert counts(conn, pid) == (1, 1)


def test_mysql_rollback_then_restart_retry_publishes_atomic_head_and_manifest(
    core_database, cold_branch
):
    pid, gid, _, _, projection = cold_branch
    with pytest.raises(RuntimeError, match="cancel"):
        with core_database.transaction() as conn:
            digests.publish(conn, pid, gid, projection)
            raise RuntimeError("cancel")
    with core_database.connection() as conn:
        assert counts(conn, pid) == (0, 0)
    # A fresh transaction simulates restart; source key makes retries idempotent.
    for _ in range(2):
        with core_database.transaction() as conn:
            digests.publish(conn, pid, gid, projection)
    with core_database.connection() as conn:
        assert counts(conn, pid) == (1, 1)
        version = digests.read_version(
            conn, pid, gid, projection["cold_cards"][0]["version_id"]
        )
        assert version["source_manifest"]["facts"][0]["claim"].startswith("87/87")
        with pytest.raises(repo.SolvingNotFound):
            digests.read_version(conn, pid, "other-goal", version["version_id"])


def test_mysql_summary_basis_records_run_and_does_not_recertify_old_wording(
    core_database, cold_branch
):
    pid, gid, _, fid, _ = cold_branch
    with core_database.transaction() as conn:
        sg = graph.add_subgoal(
            conn,
            pid,
            gid,
            "ownership question",
            success_criteria="same identity and owner",
        )
        first = graph.update_subgoal(
            conn, pid, sg["id"], "anonymous control only", [fid], run_id="run-1"
        )
        assert first["summary_basis"]["fact_ids"] == [fid]
        assert first["summary_basis"]["run_id"] == "run-1"
        facts = {f["id"]: f for f in repo.detail(conn, pid)["facts"]}
        assert summary_basis_status(first, facts)["status"] == "valid"
        fresh = repo.create_fact(conn, pid, {"claim": "new identity condition"})
        second = graph.update_subgoal(
            conn, pid, sg["id"], first["summary"], [fresh["id"]], run_id="run-2"
        )
        assert summary_basis_status(second, {fresh["id"]: fresh})["status"] == "stale"
        assert "依据变化" in second["summary_basis"]["invalid_reasons"][0]
