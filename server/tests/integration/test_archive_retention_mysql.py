"""Real MySQL retention sweep: only expired, unreferenced archive rows go."""

from datetime import timedelta

from sqlalchemy import insert, select

from cyber_agent.core.projects.repository import insert_project
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import retention
from tests.binding_support import project_stub
from tests.integration.test_dast_deadline import owner_id as _owner_id_fixture

owner_id = _owner_id_fixture
VERSIONS, HEADS = t.investigation_digest_versions, t.investigation_digest_heads
RECEIPTS, RUNS = t.investigation_tool_receipts, t.project_runs


def test_sweep_keeps_heads_recent_rows_pending_runs_and_step_authorship(
    core_database, owner_id
):
    project = project_stub(id=owner_id(), project_type="dast")
    now = utc_now()
    old, recent = now - retention.RETENTION - timedelta(hours=1), now

    def version(conn, name, created_at, *, head=False):
        version_id = name.ljust(64, "0")
        conn.execute(
            insert(VERSIONS).values(
                version_id=version_id, project_id=project.id, goal_id="g1",
                branch_key=f"step:{name}", schema_version=1, body_json={},
                source_manifest_json={}, created_at=created_at,
            )
        )
        if head:
            conn.execute(
                insert(HEADS).values(
                    project_id=project.id, goal_id="g1",
                    branch_key=f"step:{name}", version_id=version_id,
                )
            )

    def receipt(conn, run, call, tool, created_at):
        conn.execute(
            insert(RECEIPTS).values(
                project_id=project.id, run_id=f"{project.id}/{run}", attempt=1,
                tool_call_id=call, tool_name=tool, payload_hash="0" * 64,
                value_json={}, created_at=created_at,
            )
        )

    with core_database.transaction() as conn:
        insert_project(conn, project)
        repo.create_project(conn, project, {"origin": "fixture", "goal": "retention"})
        version(conn, "a", old)
        version(conn, "b", old, head=True)
        version(conn, "c", recent)
        for run, status in (("done", "succeeded"), ("live", "running")):
            conn.execute(
                insert(RUNS).values(
                    run_id=f"{project.id}/{run}", project_id=project.id,
                    scenario="dast", task_kind="execute", worker_profile="test",
                    status=status, spec_json={}, spec_sha256="0" * 64,
                    context_json={}, created_at=old, updated_at=old,
                )
            )
        receipt(conn, "done", "old-read", "get_graph", old)
        receipt(conn, "done", "old-steps", "add_steps", old)
        receipt(conn, "done", "new-read", "get_graph", recent)
        receipt(conn, "live", "old-live", "get_graph", old)

    def remaining(conn):
        return (
            {
                v.rstrip("0")
                for v in conn.execute(
                    select(VERSIONS.c.version_id).where(
                        VERSIONS.c.project_id == project.id
                    )
                ).scalars()
            },
            set(
                conn.execute(
                    select(RECEIPTS.c.tool_call_id).where(
                        RECEIPTS.c.project_id == project.id
                    )
                ).scalars()
            ),
        )

    first = retention.sweep(core_database, now=now)
    with core_database.connection() as conn:
        assert remaining(conn) == ({"b", "c"}, {"old-steps", "new-read", "old-live"})
    assert first["digest_versions"] >= 1 and first["tool_receipts"] >= 1
    retention.sweep(core_database, now=now)
    with core_database.connection() as conn:
        assert remaining(conn) == ({"b", "c"}, {"old-steps", "new-read", "old-live"})
