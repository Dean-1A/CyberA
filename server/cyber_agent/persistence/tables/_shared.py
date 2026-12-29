"""Unified MySQL 5.7 schema. No ORM, foreign keys, CHECKs or JSON indexes.

Identifiers use ascii_bin; human/source-derived keys use utf8mb4_bin. SQL DDL
is rendered from this metadata so code and deployment stay aligned
share the same table/column names.
"""

from sqlalchemy import Column, MetaData, Table, UniqueConstraint
from sqlalchemy.dialects.mysql import (
    BIGINT,
    CHAR,
    DATETIME,
    INTEGER,
    JSON,
    LONGTEXT,
    TEXT,
    VARCHAR,
)

from cyber_agent.persistence.schema_comments import COLUMN_COMMENTS, COLUMN_OVERRIDES

metadata = MetaData()


def string(name, length=128, *, nullable=False, ascii=False):
    return Column(
        name,
        VARCHAR(length, charset="ascii", collation="ascii_bin")
        if ascii
        else VARCHAR(length),
        nullable=nullable,
    )


def identifier(name, length=128, *, nullable=False, primary_key=False):
    column = string(name, length, nullable=nullable, ascii=True)
    column.primary_key = primary_key
    return column


def timestamp(name, *, nullable=False):
    return Column(name, DATETIME(fsp=6), nullable=nullable)


def json_column(name, *, nullable=False):
    return Column(name, JSON(none_as_null=True), nullable=nullable)


def text_column(name, *, nullable=False, long=False):
    return Column(name, LONGTEXT if long else TEXT, nullable=nullable)


def number(name, *, nullable=False, default=None, big=False):
    return Column(
        name,
        BIGINT(unsigned=True) if big else INTEGER(unsigned=True),
        nullable=nullable,
        server_default=default,
    )


def digest(name, *, nullable=False):
    return Column(
        name, CHAR(64, charset="ascii", collation="ascii_bin"), nullable=nullable
    )


def pk(name="pk_id"):
    return Column(name, BIGINT(unsigned=True), primary_key=True, autoincrement=True)


def parent_key(name):
    return Column(name, BIGINT(unsigned=True), primary_key=True, autoincrement=False)


def table(name, *columns, comment):
    for column in columns:
        if isinstance(column, Column):
            column.comment = COLUMN_OVERRIDES.get(
                (name, column.name), COLUMN_COMMENTS[column.name]
            )
    return Table(
        name,
        metadata,
        *columns,
        mysql_engine="InnoDB",
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_bin",
        mysql_row_format="DYNAMIC",
        comment=comment,
    )


def unique(name, *columns):
    return UniqueConstraint(*columns, name=name.replace("uk_", "uniq_", 1))
