from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import CheckConstraint, UniqueConstraint
from sqlalchemy.dialects.mysql import BIGINT, INTEGER, TINYINT

from cyber_agent.persistence.tables import metadata, render_schema
from tests.schema_contract import EXPECTED_TABLES

DDL = Path(__file__).resolve().parents[3] / "sql" / "mysql_schema.sql"


def test_mysql_ddl_follows_company_key_policy() -> None:
    sql = DDL.read_text(encoding="utf-8")
    assert sql == render_schema()
    assert "FOREIGN KEY" not in sql.upper()
    assert "CREATE DATABASE" not in sql.upper()
    assert len(re.findall(r"CREATE TABLE\s", sql)) == len(EXPECTED_TABLES)
    assert set(metadata.tables) == EXPECTED_TABLES

    # One-to-one scenario aggregates use the Project business key rather than
    # inventing another identity. Every other primary key remains numeric.
    project_key_tables = {"investigation_projects"}
    for table in metadata.tables.values():
        assert table.comment and table.comment.strip(), table.name
        assert all(
            column.comment and column.comment.strip() for column in table.columns
        ), table.name
        assert table.dialect_options["mysql"]["collate"] == "utf8mb4_bin"
        assert not table.foreign_keys
        assert not any(isinstance(c, CheckConstraint) for c in table.constraints)
        primary = list(table.primary_key.columns)
        assert len(primary) == 1
        if table.name in project_key_tables:
            assert primary[0].name == "project_id"
            assert primary[0].type.charset == "ascii"
        else:
            assert isinstance(primary[0].type, (INTEGER, BIGINT, TINYINT))
            assert primary[0].type.unsigned
        unique = [c for c in table.constraints if isinstance(c, UniqueConstraint)]
        assert all(c.name.startswith("uniq_") for c in unique)
        assert all(index.name.startswith("idx_") for index in table.indexes)
