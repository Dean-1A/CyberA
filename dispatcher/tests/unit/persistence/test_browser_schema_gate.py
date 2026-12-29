import pytest
from sqlalchemy import create_engine

from agent_dispatcher.persistence import Database
from agent_dispatcher.persistence.tables import metadata


@pytest.mark.parametrize("create_schema", [None, False])
def test_schema_mismatch_fails_at_startup(tmp_path, create_schema):
    url = f"sqlite:///{tmp_path / 'mismatch.sqlite'}"
    engine = create_engine(url)
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE agent_run_attempts DROP COLUMN browser_json")
    engine.dispose()
    with pytest.raises(RuntimeError, match="schema mismatch; rebuild it from sql/mysql_schema.sql"):
        Database(url, create_schema=create_schema)


def test_current_schema_passes(tmp_path):
    url = f"sqlite:///{tmp_path / 'current.sqlite'}"
    created = Database(url)
    created.close()
    checked = Database(url, create_schema=False)
    checked.close()
