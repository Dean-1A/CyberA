"""DDL 与 metadata 必须一致，回调/重试时间不能舍入到未来一秒。"""

from sqlalchemy import DateTime
from sqlalchemy.dialects import mysql

from agent_dispatcher.persistence.tables import metadata


def test_all_datetime_columns_preserve_microseconds_on_mysql():
    columns = [(table.name, column) for table in metadata.tables.values() for column in table.c if isinstance(column.type, DateTime)]
    assert columns
    for table, column in columns:
        assert column.type.compile(dialect=mysql.dialect()) == "DATETIME(6)", f"{table}.{column.name}"
