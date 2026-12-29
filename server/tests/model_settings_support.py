"""Explicit fake catalog/capacity for isolated Server tests; never calls Dispatcher."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from dispatcher_contracts import LlmCapacity
from dispatcher_contracts.registry import LlmModelDirectory
from sqlalchemy import delete, insert, select

from cyber_agent.core.model_settings import (
    ModelSettingsStore,
    SettingsChange,
)


@contextmanager
def preserve_shared_settings(database):
    """Restore globals even when a test fails; project fixtures own project cleanup."""
    from cyber_agent.persistence.tables import model_settings, project_read_endpoints

    tables = (model_settings, project_read_endpoints)
    with database.connection() as conn:
        saved = [list(conn.execute(select(table)).mappings()) for table in tables]
    try:
        yield
    finally:
        with database.transaction() as conn:
            for table, rows in zip(tables, saved, strict=True):
                conn.execute(delete(table))
                if rows:
                    conn.execute(insert(table), [dict(row) for row in rows])


MODEL_LIMITS = {"model-bootstrap": 5, "model-reason": 2, "model-explore": 3}
ROUTES = [
    ("pi-primary", "dast-local"),
]


def bounds(total):
    return dict(
        key_capacity=total,
        key_in_use=0,
        key_available=total,
        effective_capacity=min(total, 5),
        effective_available=min(total, 5),
    )


def capacity_example():
    now = datetime.now(UTC)
    return LlmCapacity(
        config_version=1,
        ready=True,
        snapshot_at=now,
        valid_until=now + timedelta(seconds=15),
        **bounds(5),
        profiles=[
            dict(
                **bounds(limit),
                worker_profile=w,
                runtime_kind="docker",
                runtime_profile=r,
                llm_model_id=m,
                api="openai-responses",
            )
            for w, r in ROUTES
            for m, limit in MODEL_LIMITS.items()
        ],
        models=[
            dict(**bounds(limit), llm_model_id=m, api="openai-responses")
            for m, limit in MODEL_LIMITS.items()
        ],
    )


def directory_example():
    return LlmModelDirectory(
        version=1,
        ready=True,
        models=[
            dict(
                llm_model_id=m,
                display_name=m,
                api="openai-responses",
                context_window=10000,
                max_tokens=1000,
                thinking="off",
                model_revision=1,
                worker_profile=w,
                runtime_kind="docker",
                runtime_profile=r,
                available=True,
            )
            for w, r in ROUTES
            for m in MODEL_LIMITS
        ],
    )


def configure_models(db):
    store = ModelSettingsStore(db)
    return store.apply(
        SettingsChange(
            expected_version=store.get().version,
            # One model per stage, so tests can tell a Decide from an Execute.
            stage_routes={
                name: {
                    stage: "model-" + stage
                    for stage in ("reason", "explore")
                }
                for name in ("dast",)
            },
        ),
        directory_example(),
    )
