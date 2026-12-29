from sqlalchemy import inspect

SECURITY_TABLES = {"security_findings"}


def test_new_schema_bootstraps_on_disposable_mysql(core_database):
    core_database.verify_schema()
    with core_database.connection() as conn:
        assert SECURITY_TABLES <= set(inspect(conn).get_table_names())
        for name in SECURITY_TABLES:
            assert not inspect(conn).get_foreign_keys(name)
