"""Role-specific pools rotate independently of the shared Execute task kind."""

from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    insert,
    update,
)

from cyber_agent.core import model_settings


def routes(monkeypatch, stage, models):
    monkeypatch.setattr(
        model_settings,
        "load_settings",
        lambda conn: SimpleNamespace(stage_routes={"dast": {stage: models}}),
    )


@pytest.fixture
def run_store(monkeypatch):
    engine = create_engine("sqlite://")
    metadata = MetaData()
    runs = Table(
        "project_runs",
        metadata,
        Column("pk_id", Integer, primary_key=True),
        Column("scenario", String),
        Column("task_kind", String),
        Column("context_json", JSON),
        Column("spec_json", JSON),
        Column("llm_model_id", String),
        Column("created_at", DateTime),
    )
    metadata.create_all(engine)
    monkeypatch.setattr(model_settings, "project_runs", runs)
    with engine.begin() as conn:
        yield conn, runs
    engine.dispose()


def saved(
    runs,
    conn,
    index,
    task_kind,
    model,
    *,
    stage=None,
    fresh=True,
    scenario="dast",
):
    context = {"model_pool_selection": fresh}
    if stage is not None:
        context["model_stage"] = stage
    conn.execute(
        insert(runs).values(
            pk_id=index,
            scenario=scenario,
            task_kind=task_kind,
            context_json=context,
            spec_json={"llm_model_id": model},
            llm_model_id=model,
            created_at=datetime(2026, 9, 20) + timedelta(seconds=index),
        )
    )


@pytest.mark.parametrize(
    "stage,task_kind",
    [
        ("explore", "execute"),
        ("reason", "decide"),
    ],
)
def test_persisted_role_pool_ignores_newer_other_roles_and_resumes(
    monkeypatch, run_store, stage, task_kind
):
    conn, runs = run_store
    saved(runs, conn, 1, task_kind, "m2", stage=stage)
    saved(
        runs,
        conn,
        2,
        task_kind,
        "m1",
        stage="explore" if stage != "explore" else "bootstrap",
    )
    saved(runs, conn, 3, task_kind, "m1", stage=stage, fresh=False)
    saved(runs, conn, 4, task_kind, "m1", stage=stage, scenario="other")
    routes(monkeypatch, stage, ["m1", "m2", "m3"])
    assert model_settings.stage_models(conn, "dast", stage) == ["m3", "m1", "m2"]


@pytest.mark.parametrize(
    "query_kind,old_kind,stage",
    [
        ("reason", "decide", "reason"),
        ("decide", "reason", "reason"),
        ("explore", "execute", "explore"),
        ("execute", "explore", "explore"),
        ("bootstrap", "bootstrap", "bootstrap"),
    ],
)
def test_persisted_runs_rotate_by_stage_or_task_kind(
    monkeypatch, run_store, query_kind, old_kind, stage
):
    conn, runs = run_store
    saved(runs, conn, 1, old_kind, "m1", stage=old_kind, scenario="dast")
    routes(monkeypatch, stage, ["m1", "m2"])
    assert model_settings.stage_models(conn, "dast", query_kind) == ["m2", "m1"]


def test_persisted_rotation_reads_the_model_column_not_the_spec(monkeypatch, run_store):
    conn, runs = run_store
    saved(runs, conn, 1, "decide", "m1", stage="reason")
    conn.execute(update(runs).values(llm_model_id="m2"))
    routes(monkeypatch, "reason", ["m1", "m2", "m3"])
    assert model_settings.stage_models(conn, "dast", "reason") == ["m3", "m1", "m2"]


def draft(task_kind, model, stage=None, *, fresh=True, scenario="dast"):
    context = {"model_pool_selection": fresh}
    if stage is not None:
        context["model_stage"] = stage
    return SimpleNamespace(
        context=context,
        spec=SimpleNamespace(
            llm_model_id=model,
            correlation=SimpleNamespace(task_kind=task_kind, scenario=scenario),
        ),
    )


def test_current_batch_role_allocation_takes_precedence_without_querying_database(monkeypatch):
    conn = Mock()
    selected = [
        draft("execute", "m2", "bootstrap"),
        draft("execute", "m1", "explore"),
        draft("execute", "m1", "bootstrap", fresh=False),
        draft("execute", "m1", "bootstrap", scenario="other"),
    ]
    routes(monkeypatch, "bootstrap", ["m1", "m2", "m3"])
    assert model_settings.stage_models(conn, "dast", "bootstrap", selected) == [
        "m3", "m1", "m2",
    ]
    conn.execute.assert_not_called()


@pytest.mark.parametrize("stored_stage", [None, "execute", "explore"])
def test_current_batch_execute_aliases_share_the_explore_pool(monkeypatch, stored_stage):
    conn = Mock()
    routes(monkeypatch, "explore", ["m1", "m2"])
    assert model_settings.stage_models(
        conn, "dast", "explore", [draft("execute", "m1", stored_stage, scenario="dast")]
    ) == ["m2", "m1"]
    conn.execute.assert_not_called()


def test_unknown_old_model_and_empty_history_start_at_pool_head(monkeypatch, run_store):
    conn, runs = run_store
    routes(monkeypatch, "bootstrap", ["m1", "m2"])
    assert model_settings.stage_models(conn, "dast", "bootstrap") == ["m1", "m2"]
    saved(runs, conn, 1, "execute", "removed-model", stage="bootstrap")
    assert model_settings.stage_models(conn, "dast", "bootstrap") == ["m1", "m2"]


def test_rotation_searches_past_a_page_of_other_roles_and_resumes(monkeypatch, run_store):
    conn, runs = run_store
    saved(runs, conn, 1, "execute", "m2", stage="bootstrap")
    for index in range(2, 140):
        saved(runs, conn, index, "execute", "m1", stage="explore")
    saved(runs, conn, 140, "execute", "m1", stage="bootstrap", fresh=False)
    saved(runs, conn, 141, "execute", "m1", stage="bootstrap", scenario="other")
    routes(monkeypatch, "bootstrap", ["m1", "m2", "m3"])
    assert model_settings.stage_models(conn, "dast", "bootstrap") == ["m3", "m1", "m2"]


def test_rotation_keeps_timestamp_order_and_primary_key_ties_across_pages(monkeypatch, run_store):
    conn, runs = run_store
    timestamp = datetime(2026, 9, 21)
    for index in range(1, 132):
        saved(runs, conn, index, "execute", "m1", stage="explore")
    saved(runs, conn, 200, "execute", "m2", stage="bootstrap")
    saved(runs, conn, 201, "execute", "m1", stage="bootstrap")
    conn.execute(update(runs).values(created_at=timestamp))
    conn.execute(
        update(runs).where(runs.c.pk_id.in_([200, 201])).values(
            created_at=timestamp - timedelta(seconds=1)
        )
    )
    routes(monkeypatch, "bootstrap", ["m1", "m2", "m3"])
    assert model_settings.stage_models(conn, "dast", "bootstrap") == ["m2", "m3", "m1"]
