"""把当前 table metadata 写成 sql/mysql_schema.sql。不连接数据库。"""

from __future__ import annotations

from pathlib import Path

from cyber_agent.persistence.tables import render_schema


def main() -> None:
    Path("sql/mysql_schema.sql").write_text(render_schema(), encoding="utf-8")


if __name__ == "__main__":
    main()
