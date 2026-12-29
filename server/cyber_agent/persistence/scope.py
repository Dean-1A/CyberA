"""Business environment ownership. IDs stay globally unique across namespaces."""

import re
from contextlib import contextmanager
from contextvars import ContextVar

from sqlalchemy import select

from cyber_agent.persistence.tables import projects


def validate_namespace(value: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value):
        raise ValueError("namespace must match [a-z0-9][a-z0-9_-]{0,63}")
    return value


# Read-only requests may target a project from another business environment
# that shares this database. Writes always run with the server's own namespace.
_read_namespace: ContextVar[str | None] = ContextVar(
    "cyber_agent_read_namespace", default=None
)


@contextmanager
def reading_namespace(value: str):
    """Serve repository reads from another namespace for the wrapped block."""
    token = _read_namespace.set(value)
    try:
        yield
    finally:
        _read_namespace.reset(token)


def namespace(conn) -> str:
    return (
        _read_namespace.get()
        or conn.info.get("cyber_agent_namespace", "default")
    )


def project_scope(conn, project_id_column):
    return project_id_column.in_(
        select(projects.c.id).where(projects.c.namespace == namespace(conn))
    )
