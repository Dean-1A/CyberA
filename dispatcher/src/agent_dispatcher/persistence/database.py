from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from sqlalchemy import Engine, create_engine, inspect, text
from sqlalchemy.engine import Connection

from agent_dispatcher.persistence.tables import metadata


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Database:
    def __init__(self, url: str, *, create_schema: bool | None = None) -> None:
        self.url = url
        if url.startswith("sqlite:///"):
            raw_path = url.removeprefix("sqlite:///")
            if raw_path and raw_path != ":memory:":
                Path(raw_path).expanduser().resolve().parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )
        kwargs = {"pool_pre_ping": True, "hide_parameters": True}
        if url == "sqlite:///:memory:":
            from sqlalchemy.pool import StaticPool

            kwargs.update(
                {
                    "connect_args": {"check_same_thread": False},
                    "poolclass": StaticPool,
                }
            )
        self.engine: Engine = create_engine(url, **kwargs)
        should_create = (
            url.startswith("sqlite") if create_schema is None else create_schema
        )
        if should_create:
            metadata.create_all(self.engine)
        self._require_schema()

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        with self.engine.connect() as conn:
            if self.engine.dialect.name == "sqlite":
                # SQLite has no row locks; serialize local test/single-host writers.
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            else:
                conn.begin()
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    @contextmanager
    def connection(self) -> Iterator[Connection]:
        with self.engine.connect() as conn:
            yield conn

    def close(self) -> None:
        self.engine.dispose()

    def _require_schema(self) -> None:
        """Fail at startup, not per request, on a database that is not the current schema."""
        with self.engine.connect() as conn:
            conn.execute(text("SELECT 1 FROM agent_runs LIMIT 1"))
            inspector = inspect(conn)
            columns = {
                table: {c["name"]: c for c in inspector.get_columns(table)}
                for table in (
                    "agent_runs",
                    "execution_environments",
                    "agent_run_attempts",
                    "approval_requests",
                )
            }
        if (
            any(
                "namespace" not in columns[table] or columns[table]["namespace"]["nullable"]
                for table in ("agent_runs", "execution_environments")
            )
            or "browser_json" not in columns["agent_run_attempts"]
            or "pending_fingerprint" not in columns["approval_requests"]
        ):
            raise RuntimeError(
                "Dispatcher database schema mismatch; rebuild it from sql/mysql_schema.sql"
            )
