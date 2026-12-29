"""只生成新 LLM 基线 DDL，不连接数据库，不改变其他业务表定义。"""

import re
from pathlib import Path

from sqlalchemy import UniqueConstraint
from sqlalchemy.dialects.mysql import dialect
from sqlalchemy.schema import CreateColumn

from agent_dispatcher.persistence.tables import metadata


def render_llm_schema() -> str:
    engine = dialect()
    definitions = []
    for table in metadata.tables.values():
        if not table.name.startswith("llm_"):
            continue
        lines = []
        for column in table.columns:
            definition = str(CreateColumn(column).compile(dialect=engine))
            definition = re.sub(
                r"^`?" + column.name + r"`?\b", "`" + column.name + "`", definition
            )
            lines.append("  " + definition)

        def names(columns):
            return ", ".join(f"`{c.name}`" for c in columns)

        lines.append(f"  PRIMARY KEY ({names(table.primary_key.columns)})")
        for constraint in sorted(
            (c for c in table.constraints if isinstance(c, UniqueConstraint)),
            key=lambda c: c.name,
        ):
            lines.append(
                f"  UNIQUE KEY `{constraint.name}` ({names(constraint.columns)})"
            )
        for index in sorted(table.indexes, key=lambda i: i.name):
            lines.append(f"  KEY `{index.name}` ({names(index.columns)})")
        definitions.append(
            f"CREATE TABLE `{table.name}` (\n"
            + ",\n".join(lines)
            + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='"
            + table.comment
            + "';"
        )
    return (
        "\n\n".join(definitions)
        + "\n\nINSERT INTO `llm_config_state` (`id`, `version`, `updated_at`) VALUES (1, 0, UTC_TIMESTAMP(6));\n"
    )


def main():
    target = Path("sql/mysql_schema.sql")
    sql = target.read_text()
    sql = re.sub(r"CREATE TABLE `llm_[^`]+` \(.*?;\n\n?", "", sql, flags=re.S)
    sql = re.sub(r"INSERT INTO `llm_config_state`[^;]+;\n?", "", sql)
    target.write_text(sql.rstrip() + "\n\n" + render_llm_schema())


if __name__ == "__main__":
    main()
