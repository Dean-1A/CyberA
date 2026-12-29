"""The coverage ledger compares a JSON-cited id with ascii_bin identifier columns."""

from sqlalchemy import select
from sqlalchemy.dialects import mysql, sqlite

from cyber_agent.scenarios.investigation.assets.coverage import OBS, valid_exclusions


def sql(statement, dialect):
    return str(statement.compile(dialect=dialect))


def test_mysql_converts_only_the_json_derived_side_of_the_probe_comparison():
    rendered = sql(valid_exclusions("p"), mysql.dialect())
    assert "AS CHAR CHARACTER SET ascii) COLLATE ascii_bin" in rendered
    # The indexed identifier column is compared as it is, never wrapped.
    assert "coverage_probe.id = (CAST(" in rendered
    assert rendered.count("COLLATE ascii_bin") == 1


def test_other_dialects_compile_the_comparison_without_collation_syntax():
    # The unit tests run these queries on SQLite, which has no ascii_bin collation.
    rendered = sql(valid_exclusions("p"), sqlite.dialect())
    assert "ascii_bin" not in rendered and "CHARACTER SET" not in rendered


def test_unrelated_json_comparisons_are_left_alone_on_mysql():
    statement = select(OBS.c.id).where(OBS.c.attributes_json["source_kind"].as_string() == "agent_exclusion")
    assert "ascii_bin" not in sql(statement, mysql.dialect())
