"""Retention for immutable archives whose only readers are short-lived.

Digest versions serve `get_node(digest_version_id=...)` for the Runs frozen
with them; tool receipts serve idempotent replay of one live tool call. Facts,
Steps, observations and Findings live in their own tables and are never
touched here.
"""

from datetime import timedelta

from sqlalchemy import delete, select

from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import project_scope
from cyber_agent.persistence.tables import (
    investigation_digest_heads as heads,
)
from cyber_agent.persistence.tables import (
    investigation_digest_versions as versions,
)
from cyber_agent.persistence.tables import (
    investigation_tool_receipts as receipts,
)
from cyber_agent.persistence.tables import project_runs
from cyber_agent.scenarios.investigation import repository as repo

RETENTION = timedelta(days=7)
# Both sweeps scan their table once when nothing is left to delete.
INTERVAL_SECONDS = 24 * 3600
BATCH = 500


def _delete_batches(database, table, condition, *, lock_project=None):
    total = 0
    while True:
        with database.transaction() as conn:
            if lock_project is not None:
                # publish() re-points heads under this lock; a version must not
                # become a head between the check and the delete.
                repo.scope(conn, lock_project, lock=True)
            ids = list(
                conn.execute(
                    select(table.c.pk_id)
                    .where(project_scope(conn, table.c.project_id), condition)
                    .order_by(table.c.pk_id)
                    .limit(BATCH)
                ).scalars()
            )
            if ids:
                conn.execute(delete(table).where(table.c.pk_id.in_(ids)))
        total += len(ids)
        if len(ids) < BATCH:
            return total


def sweep(database, *, now=None):
    """Delete this namespace's expired archive rows; returns the counts."""
    cutoff = (now or utc_now()) - RETENTION
    with database.connection() as conn:
        projects = list(
            conn.execute(
                select(versions.c.project_id)
                .where(
                    project_scope(conn, versions.c.project_id),
                    versions.c.created_at < cutoff,
                )
                .distinct()
            ).scalars()
        )
    superseded = 0
    for project_id in projects:
        superseded += _delete_batches(
            database,
            versions,
            (versions.c.project_id == project_id)
            & (versions.c.created_at < cutoff)
            & versions.c.version_id.not_in(
                select(heads.c.version_id).where(heads.c.project_id == project_id)
            ),
            lock_project=project_id,
        )
    # A Run that is no longer pending never retries a tool call. add_steps
    # receipts stay: history.py derives Step authors from them for old rows.
    settled = _delete_batches(
        database,
        receipts,
        (receipts.c.created_at < cutoff)
        & (receipts.c.tool_name != "add_steps")
        & ~select(project_runs.c.pk_id)
        .where(
            project_runs.c.run_id == receipts.c.run_id,
            project_runs.c.status.in_(sorted(PENDING_STATUSES)),
        )
        .exists(),
    )
    return {"digest_versions": superseded, "tool_receipts": settled}
