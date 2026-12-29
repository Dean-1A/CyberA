"""Shared SQLite store and Step/Fact helpers for Finding tests."""

from __future__ import annotations

from datetime import UTC, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    MetaData,
    Table,
    TypeDecorator,
    UniqueConstraint,
    create_engine,
    insert,
)
from sqlalchemy.pool import StaticPool

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now

PROJECT_A = "proj_" + "a" * 32


class _SqliteUTCDateTime(TypeDecorator):
    impl = DateTime
    cache_ok = True

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


@pytest.fixture
def store():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    md = MetaData()
    for source in t.metadata.tables.values():
        cols, constraints = [], []
        for col in source.c:
            is_int_pk = col.primary_key and col.name in {"pk_id", "id"} and "INT" in str(col.type).upper()
            if is_int_pk:
                kind = Integer()
            elif "DATETIME" in str(col.type).upper():
                kind = _SqliteUTCDateTime()
            else:
                kind = col.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            cols.append(Column(col.name, kind, primary_key=col.primary_key, nullable=True))
        for constraint in source.constraints:
            if isinstance(constraint, UniqueConstraint) and len(constraint.columns) > 1:
                constraints.append(
                    UniqueConstraint(*[c.name for c in constraint.columns], name=constraint.name)
                )
        Table(source.name, md, *cols, *constraints)
    md.create_all(engine)
    now = utc_now()
    with engine.begin() as conn:
        conn.execute(
            insert(t.projects).values(
                id=PROJECT_A,
                project_type="dast",
                title="DAST",
                status="active",
                created_at=now,
                updated_at=now,
                execution_seconds=0,
            )
        )
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PROJECT_A,
                phase="solving",
                runtime_version=2,
                origin_description="{}",
                frontier_revision=0,
                asset_revision=0,
                next_goal_no=2,
                next_fact_no=10,
                next_intent_no=10,
                next_hint_no=1,
                next_subgoal_no=1,
            )
        )
    yield engine
    engine.dispose()


def _add_fact(conn, project_id, fact_id, intent_id="i001", *, claim="claim", evidence="src/parser.c:42 bounds checked"):
    conn.execute(
        insert(t.investigation_facts).values(
            project_id=project_id,
            id=fact_id,
            claim=claim,
            evidence=evidence,
            created_at=utc_now(),
        )
    )
    conn.execute(
        insert(t.investigation_intent_edges).values(
            project_id=project_id,
            intent_id=intent_id,
            fact_id=fact_id,
            edge_role="product",
        )
    )


def _add_step(conn, project_id, intent_id, *, goal_id="g001", concluded=True, offset_sec=0, followup_finding_id=None):
    base = utc_now() - timedelta(minutes=20) + timedelta(seconds=offset_sec)
    conn.execute(
        insert(t.investigation_intents).values(
            id=intent_id,
            project_id=project_id,
            goal_id=goal_id,
            description=f"step {intent_id}",
            creator="decide",
            worker="pi-primary",
            followup_finding_id=followup_finding_id,
            created_at=base,
            concluded_at=(base + timedelta(seconds=10)) if concluded else None,
        )
    )


def _run(task_kind="execute", work_ref="i001", run_id="run-1", goal_id="g001"):
    return SimpleNamespace(
        run_id=run_id,
        task_kind=task_kind,
        work_ref=work_ref,
        context={"goal_id": goal_id},
        worker_profile="pi-primary",
    )
