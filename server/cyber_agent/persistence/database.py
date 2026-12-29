"""MySQL-only SQLAlchemy Core foundation.

Normal startup verifies an operator-applied schema; it never creates, migrates
or drops tables. This is the only application Database implementation.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any, TypeVar

import pymysql.converters
from pymysql.constants import FIELD_TYPE
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Connection, make_url

from cyber_agent.persistence.scope import validate_namespace
from cyber_agent.persistence.tables import SCHEMA_TABLES, metadata

ModelT = TypeVar("ModelT")


class SchemaError(RuntimeError):
    pass


class DuplicateKeyError(RuntimeError):
    pass


class ContentionError(RuntimeError):
    pass


def utc_now() -> datetime:
    return datetime.now(UTC)


def is_read_only_snapshot(conn: Connection) -> bool:
    """A checkout-local marker. Unlike Connection.info, it cannot leak via the pool."""
    return (
        isinstance(conn, Connection)
        and conn.get_execution_options().get("cyber_agent_read_only") is True
    )


def _read_utc(value: Any) -> Any:
    converted = pymysql.converters.convert_datetime(value)
    return (
        converted.replace(tzinfo=UTC) if isinstance(converted, datetime) else converted
    )


def _write_utc(value: datetime, mapping: dict | None = None) -> str:
    if value.tzinfo is not None:
        value = value.astimezone(UTC).replace(tzinfo=None)
    return pymysql.converters.escape_datetime(value, mapping)


_CONVERSIONS = {
    **pymysql.converters.conversions,
    FIELD_TYPE.DATETIME: _read_utc,
    datetime: _write_utc,
}


def row_model(model: type[ModelT], row: Mapping[str, Any], **extra: Any) -> ModelT:
    values = dict(row)
    values.pop("pk_id", None)
    values.pop("namespace", None)
    for key in tuple(values):
        if key.endswith("_json"):
            value = values.pop(key)
            values[key.removesuffix("_json")] = (
                json.loads(value) if isinstance(value, (str, bytes)) else value
            )
    return model(**{**values, **extra})


def _translate_driver_errors(context: Any) -> None:
    code = getattr(context.original_exception, "args", (None,))[0]
    # Do not put the driver's SQL, bound source text or credentials in domain errors.
    if code == 1062:
        raise DuplicateKeyError(
            "unique business key already exists"
        ) from context.original_exception
    if code in {1205, 1213}:
        raise ContentionError(
            "database write contention; retry the transaction"
        ) from context.original_exception


class Database:
    def __init__(self, url: str, *, pool_size: int = 5, namespace: str = "default"):
        self.namespace = validate_namespace(namespace)
        try:
            parsed = make_url(url)
        except Exception:
            raise SchemaError("invalid CYBER_AGENT_DATABASE_URL") from None
        if parsed.drivername != "mysql+pymysql" or not parsed.database:
            raise SchemaError(
                "CYBER_AGENT_DATABASE_URL must be a mysql+pymysql URL with a database"
            )
        self._engine = create_engine(
            parsed.update_query_dict({"charset": "utf8mb4"}),
            pool_pre_ping=True,
            pool_size=pool_size,
            max_overflow=pool_size,
            pool_recycle=1800,
            isolation_level="READ COMMITTED",
            hide_parameters=True,
            connect_args={
                "conv": _CONVERSIONS,
                # A pooled connection can die mid-read (server-side kill,
                # NAT drop): without a driver read timeout the coordinator
                # thread blocks on the socket forever and the whole scenario
                # scheduler freezes until a process restart.
                "read_timeout": 60,
                "write_timeout": 60,
            },
        )
        event.listen(self._engine, "handle_error", _translate_driver_errors)

    def __repr__(self) -> str:
        return "Database(url=<redacted>)"

    def dispose(self) -> None:
        self._engine.dispose()

    @contextmanager
    def connection(self) -> Iterator[Connection]:
        with self._engine.connect() as conn:
            conn.info["cyber_agent_namespace"] = self.namespace
            yield conn

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        with self._engine.begin() as conn:
            conn.info["cyber_agent_namespace"] = self.namespace
            yield conn

    @contextmanager
    def snapshot(self) -> Iterator[Connection]:
        """Lock-free consistent reads: one REPEATABLE READ, read-only transaction.

        Multi-query views (members, edges, projections) agree with each other
        without sharing a writer's lock; writers are never blocked by it.
        """
        with self._engine.connect() as conn:
            conn.info["cyber_agent_namespace"] = self.namespace
            conn = conn.execution_options(
                isolation_level="REPEATABLE READ", cyber_agent_read_only=True
            )
            with conn.begin():
                # Applies to this transaction only; it must precede its first read.
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                yield conn

    def verify_schema(self) -> None:
        with self.connection() as conn:
            inspector = inspect(conn)
            missing = SCHEMA_TABLES - set(inspector.get_table_names())
            if missing:
                raise SchemaError(
                    f"missing tables: {', '.join(sorted(missing))}; bootstrap a fresh empty database with sql/mysql_schema.sql"
                )
            for name, expected in metadata.tables.items():
                actual = {column["name"] for column in inspector.get_columns(name)}
                missing_columns = set(expected.c.keys()) - actual
                if missing_columns:
                    raise SchemaError(
                        f"{name} is missing columns: {', '.join(sorted(missing_columns))}; the database predates this schema; bootstrap a fresh empty database with sql/mysql_schema.sql"
                    )
            collations = conn.execute(
                text(
                    "SELECT TABLE_NAME, TABLE_COLLATION FROM information_schema.TABLES "
                    "WHERE TABLE_SCHEMA = DATABASE()"
                )
            )
            if any(
                name in SCHEMA_TABLES and collation != "utf8mb4_bin"
                for name, collation in collations
            ):
                raise SchemaError("application tables must use utf8mb4_bin")
            if self._engine.dialect.server_version_info < (5, 7, 8):
                raise SchemaError("MySQL 5.7.8+ is required")


def apply_schema(database: Database) -> None:
    """Explicit bootstrap for a fresh development DB. MySQL DDL auto-commits."""
    with database.connection() as conn:
        metadata.create_all(conn, checkfirst=False)
