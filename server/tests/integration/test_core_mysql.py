"""Set CYBER_AGENT_SCHEMA_TEST_DATABASE_URL to a dedicated empty MySQL 5.7 DB.

These tests never use the application DSN and never drop tables/databases. All
writes use randomized Project ids and are rolled back or deleted by exact id.
"""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, insert, inspect, select, text

from cyber_agent.core.projects.models import Project, ProjectStatus, new_project_id
from cyber_agent.core.projects.repository import (
    get_project,
    insert_project,
    list_projects,
    set_status,
    set_title,
)
from cyber_agent.persistence.database import DuplicateKeyError, is_read_only_snapshot
from cyber_agent.persistence.tables import (
    investigation_facts,
    metadata,
    projects,
)


@pytest.fixture
def owner(core_database):
    now = datetime.now(timezone(timedelta(hours=8)))
    value = Project(
        id=new_project_id(),
        project_type="dast",
        status="initializing",
        title="权限复核 🔎",
        created_at=now,
        updated_at=now,
    )
    with core_database.transaction() as conn:
        insert_project(conn, value)
    yield value
    with core_database.transaction() as conn:
        conn.execute(delete(investigation_facts).where(investigation_facts.c.project_id == value.id))
        conn.execute(delete(projects).where(projects.c.id == value.id))


def test_mysql57_schema_binary_identifiers_and_no_foreign_keys(core_database):
    with core_database.connection() as conn:
        inspector = inspect(conn)
        assert set(metadata.tables) <= set(inspector.get_table_names())
        assert all(not inspector.get_foreign_keys(name) for name in metadata.tables)
        value = conn.execute(text("SELECT VERSION()")).scalar_one()
        assert tuple(int(part) for part in value.split("-")[0].split(".")[:2]) >= (5, 7)


def test_project_unicode_utc_filters_and_update(core_database, owner):
    with core_database.transaction() as conn:
        loaded = get_project(conn, owner.id, lock=True)
        assert loaded.title == "权限复核 🔎"
        assert loaded.created_at == owner.created_at
        assert loaded.created_at.tzinfo is UTC
        assert "findings" in loaded.capabilities
        assert (
            set_status(conn, owner.id, ProjectStatus.ACTIVE).status
            is ProjectStatus.ACTIVE
        )
        assert set_title(conn, owner.id, "复测").title == "复测"
        listed = list_projects(
            conn, project_type=owner.project_type, statuses=(ProjectStatus.ACTIVE,)
        )
        assert any(item.id == owner.id for item in listed)


def test_duplicate_key_is_translated_inside_transaction(core_database, owner):
    with core_database.transaction() as conn:
        with pytest.raises(DuplicateKeyError):
            insert_project(conn, owner)
        assert get_project(conn, owner.id).title == owner.title


def test_rollback_and_durable_source_fact_roundtrip(core_database, owner):
    before = None
    with core_database.connection() as conn:
        before = get_project(conn, owner.id)
    with pytest.raises(RuntimeError, match="abort"):
        with core_database.transaction() as conn:
            set_title(conn, owner.id, "must roll back")
            raise RuntimeError("abort")
    with core_database.connection() as conn:
        assert get_project(conn, owner.id).title == before.title
    excerpt = "source line\n" * 2_000
    with core_database.transaction() as conn:
        conn.execute(insert(investigation_facts).values(
            project_id=owner.id, id="f001", claim="Source evidence",
            evidence=excerpt, created_at=owner.created_at,
        ))
    with core_database.connection() as conn:
        loaded = conn.execute(select(investigation_facts.c.evidence).where(
            investigation_facts.c.project_id == owner.id,
            investigation_facts.c.id == "f001",
        )).scalar_one()
        assert loaded == excerpt


def test_snapshot_reads_stay_consistent_and_read_only_without_blocking_writers(core_database, owner):
    from sqlalchemy.exc import DBAPIError

    with core_database.snapshot() as reader:
        assert is_read_only_snapshot(reader)
        before = get_project(reader, owner.id).title
        with core_database.transaction() as writer:
            assert not is_read_only_snapshot(writer)
            set_title(writer, owner.id, "Updated during snapshot")
        assert get_project(reader, owner.id).title == before
        with pytest.raises(DBAPIError) as rejected:
            reader.execute(text("DELETE FROM projects WHERE 1 = 0"))
        assert rejected.value.orig.args[0] == 1792
    with core_database.connection() as conn:
        assert not is_read_only_snapshot(conn)
        assert get_project(conn, owner.id).title == "Updated during snapshot"


def test_list_and_detail_summary_queries_support_strict_grouping(core_database, owner):
    from cyber_agent.scenarios.investigation.completion_summary import (
        build_completion_summaries,
        build_completion_summary,
    )

    # Even an empty ledger exercises MySQL's GROUP BY validation. SQLite
    # accepts correlated expressions that fail on MySQL 5.7.
    with core_database.connection() as conn:
        original = conn.exec_driver_sql("SELECT @@SESSION.sql_mode").scalar_one()
        modes = set(original.split(","))
        modes.discard("")
        modes.add("ONLY_FULL_GROUP_BY")
        try:
            conn.execute(text("SET SESSION sql_mode = :mode"), {"mode": ",".join(sorted(modes))})
            batch = build_completion_summaries(conn, [owner.model_dump(mode="json")])
            assert batch[owner.id] == build_completion_summary(conn, owner)
            assert batch[owner.id]["denominator_scope"]["total_assets"] == 0
        finally:
            conn.execute(text("SET SESSION sql_mode = :mode"), {"mode": original})
