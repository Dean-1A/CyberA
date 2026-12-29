from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import UniqueConstraint

from agent_dispatcher.persistence.tables import metadata


def test_mysql_schema_covers_sqlalchemy_tables() -> None:
    sql = (
        Path(__file__).resolve().parents[3] / "sql" / "mysql_schema.sql"
    ).read_text(encoding="utf-8")
    definitions = re.findall(
        r"CREATE TABLE `([^`]+)` \((.*?)\) ENGINE=[^;]*?COMMENT='([^']*)';",
        sql, re.S,
    )
    assert {name for name, _, _ in definitions} == set(metadata.tables)
    for name, body, table_comment in definitions:
        table = metadata.tables[name]
        assert table.comment and table_comment == table.comment, name
        for column in table.columns:
            assert column.comment and column.comment.strip(), (name, column.name)
            line = re.search(rf"^  `{column.name}` .*?$", body, re.M)
            assert line and f"COMMENT '{column.comment}'" in line.group(), (name, column.name)
        sql_keys = set(re.findall(r"UNIQUE KEY `([^`]+)`", body))
        model_keys = {c.name for c in table.constraints if isinstance(c, UniqueConstraint)}
        assert sql_keys == model_keys, name
        assert all(key.startswith("uniq_") for key in sql_keys), name
        assert all(index.name.startswith("idx_") for index in table.indexes), name
