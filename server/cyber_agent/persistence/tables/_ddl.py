"""Stable operator-applied MySQL DDL; import does not execute database operations."""

from sqlalchemy import String
from sqlalchemy.dialects import mysql
from sqlalchemy.dialects.mysql.base import MySQLDDLCompiler
from sqlalchemy.schema import CreateIndex, CreateTable

from ._shared import metadata


def render_schema() -> str:
    """Explicit operator-applied DDL; never executed on normal Server startup."""

    class StableDDLCompiler(MySQLDDLCompiler):
        def post_create_table(self, table):
            # The base MySQL compiler iterates a set of options, so its output
            # order varies with PYTHONHASHSEED across processes.
            comment = self.sql_compiler.render_literal_value(table.comment, String())
            return (
                " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
                f" ROW_FORMAT=DYNAMIC COMMENT={comment}"
            )

    dialect = mysql.dialect()
    dialect.ddl_compiler = StableDDLCompiler
    statements = [
        "-- Generated from cyber_agent.persistence.tables; MySQL 5.7.8+.",
        "-- Fresh database bootstrap only. Do not apply this file to a database that already has data.",
        "SET NAMES utf8mb4 COLLATE utf8mb4_bin;",
    ]
    for item in metadata.tables.values():
        statements.append(str(CreateTable(item).compile(dialect=dialect)).strip() + ";")
        for index in sorted(item.indexes, key=lambda index: index.name):
            statements.append(str(CreateIndex(index).compile(dialect=dialect)) + ";")
    statements.append(
        "INSERT INTO model_settings (id, version, stage_routes_json, admission_json, updated_at) "
        "VALUES (1, 0, JSON_OBJECT(), "
        "JSON_OBJECT('max_active_runs', 'auto', 'max_running_projects', 5), "
        "UTC_TIMESTAMP(6));"
    )
    return (
        "\n".join(line.rstrip() for line in "\n\n".join(statements).splitlines()) + "\n"
    )
