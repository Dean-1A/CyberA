import re
import runpy
from pathlib import Path

from sqlalchemy import JSON
from sqlalchemy.dialects import mysql

from agent_dispatcher.persistence.tables import (
    llm_config_state,
    llm_key_leases,
    llm_key_models,
    llm_keys,
    llm_models,
)


def test_new_llm_ddl_is_deterministic_and_typed():
    root = Path(__file__).resolve().parents[3]
    renderer = runpy.run_path(str(root / "scripts/check/render_mysql_schema.py"))[
        "render_llm_schema"
    ]
    sql = (root / "sql/mysql_schema.sql").read_text()
    assert sql.endswith(renderer())
    assert renderer() == renderer()
    assert not re.search(r"llm_(replicas|key_quotas|pool_config)", sql)
    assert "UTC_TIMESTAMP(6)" in sql
    assert isinstance(llm_key_leases.c.process_ref.type, JSON)
    for table in (
        llm_config_state,
        llm_keys,
        llm_models,
        llm_key_models,
        llm_key_leases,
    ):
        assert re.search(r"[\u4e00-\u9fff]", table.comment)
        assert not table.foreign_keys
        for col in table.columns:
            assert re.search(r"[\u4e00-\u9fff]", col.comment)
    dialect = mysql.dialect()
    assert (
        str(llm_keys.c.secret_ciphertext.type.compile(dialect=dialect))
        == "VARBINARY(8192)"
    )
    assert (
        str(llm_keys.c.credential_version.type.compile(dialect=dialect))
        == "BIGINT UNSIGNED"
    )
    assert str(llm_keys.c.created_at.type.compile(dialect=dialect)) == "DATETIME(6)"
    assert "ascii_bin" in str(llm_keys.c.key_id.type.compile(dialect=dialect))
    assert list(llm_key_models.primary_key.columns.keys()) == ["key_id", "model_id"]
    assert list(llm_key_leases.primary_key.columns.keys()) == ["run_id", "attempt"]
