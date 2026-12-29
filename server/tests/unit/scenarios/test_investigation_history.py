"""Historical authorship is a read projection, never a rewrite of stored rows."""

from copy import deepcopy
from unittest.mock import MagicMock

from sqlalchemy import (
    JSON,
    Column,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    select,
)

from cyber_agent.persistence.tables import investigation_tool_receipts
from cyber_agent.scenarios.investigation.history import with_historical_authors


def connection(*results):
    conn = MagicMock()
    conn.execute.side_effect = [
        MagicMock(mappings=MagicMock(return_value=rows)) for rows in results
    ]
    return conn


def intent(identifier, *, author=None):
    return dict(id=identifier, created_by_run_id=author)


def test_current_rows_and_empty_history_do_not_query_receipts():
    conn = connection()
    rows = [intent("i001", author="current-decide")]
    assert with_historical_authors(conn, "project-test", rows) == rows
    assert with_historical_authors(conn, "project-test", []) == []
    conn.execute.assert_not_called()


def test_step_authors_use_exact_receipt_ids_and_keep_first_author_without_mutation():
    receipts = [
        dict(run_id="d1", value_json={"steps": [{"id": "i001"}, {"id": "i002"}]}),
        dict(run_id="d2", value_json={"steps": [{"id": "i001"}]}),
    ]
    conn = connection(receipts)
    rows = [intent("i001"), intent("i002", author="persisted"), intent("unmatched")]
    before = deepcopy(rows)

    result = with_historical_authors(conn, "project-test", rows)

    assert [row["created_by_run_id"] for row in result] == ["d1", "persisted", None]
    assert rows == before
    assert all(row is not original for row, original in zip(result, rows))
    assert conn.execute.call_count == 1
    statement = conn.execute.call_args.args[0]
    assert statement.is_select
    assert "project-test" in statement.compile().params.values()
    assert "add_steps" in statement.compile().params.values()


def test_history_queries_respect_project_and_tool_filters_in_a_real_database():
    metadata = MetaData()
    receipts = Table(
        investigation_tool_receipts.name,
        metadata,
        Column("pk_id", Integer, primary_key=True),
        Column("project_id", String),
        Column("tool_name", String),
        Column("run_id", String),
        Column("value_json", JSON),
    )
    engine = create_engine("sqlite://")
    metadata.create_all(engine)
    rows = [intent("step"), intent("other-step")]
    before = deepcopy(rows)
    try:
        with engine.begin() as conn:
            conn.execute(
                receipts.insert(),
                [
                    dict(
                        project_id="other",
                        tool_name="add_steps",
                        run_id="wrong-project",
                        value_json={"steps": [{"id": "step"}]},
                    ),
                    dict(
                        project_id="project-test",
                        tool_name="other",
                        run_id="wrong-tool",
                        value_json={"steps": [{"id": "step"}]},
                    ),
                    dict(
                        project_id="project-test",
                        tool_name="add_steps",
                        run_id="step-author",
                        value_json={"steps": [{"id": "step"}]},
                    ),
                ],
            )
            stored = list(conn.execute(select(receipts)).mappings())

            result = with_historical_authors(conn, "project-test", rows)

            assert [row["created_by_run_id"] for row in result] == [
                "step-author",
                None,
            ]
            assert rows == before
            assert list(conn.execute(select(receipts)).mappings()) == stored
    finally:
        engine.dispose()
