"""Disposable registry databases and shared Run/lease builders."""

import os

import pytest
from dispatcher_contracts.registry import LlmConfigChange
from sqlalchemy import select
from sqlalchemy.engine import make_url

from agent_dispatcher.persistence import Database
from agent_dispatcher.persistence.tables import llm_keys
from agent_dispatcher.runs.service import RunService

SECRET_A = "local-test-credential-A-abcdefghijklmnopqrstuvwxyz"
SECRET_B = "local-test-credential-B-abcdefghijklmnopqrstuvwxyz"


def pool_config(config, **overrides):
    return config.model_copy(deep=True, update=overrides)


def initial_change():
    return LlmConfigChange.model_validate(
        dict(
            expected_version=0,
            keys=[
                dict(
                    key_id=k,
                    display_name=k,
                    base_url="https://gateway.test/v1",
                    api_key=s,
                    concurrency_limit=n,
                )
                for k, s, n in [("key-a", SECRET_A, 2), ("key-b", SECRET_B, 3)]
            ],
            models=[
                dict(
                    model_id=m,
                    display_name=m,
                    api="openai-responses",
                    context_window=10000,
                    max_tokens=1000,
                    thinking="off",
                )
                for m in ["model-a", "model-b", "model-c"]
            ],
            bindings=[
                dict(key_id=k, model_id=m, upstream_model=m)
                for k, m in [
                    ("key-a", "model-a"),
                    ("key-a", "model-b"),
                    ("key-b", "model-a"),
                    ("key-b", "model-c"),
                ]
            ],
        )
    )


@pytest.fixture
def pool_db(tmp_path):
    url = os.environ.get("LLM_POOL_TEST_MYSQL")
    if url:
        parsed = make_url(url)
        assert parsed.host == "127.0.0.1" and parsed.database.startswith(
            "registry_test_"
        )
        # 入口创建独立空库；每用例另建唯一库，绝不清空已有表。
        from uuid import uuid4

        from sqlalchemy import create_engine

        name = "registry_test_" + uuid4().hex
        engine = create_engine(parsed.set(database=""))
        with engine.begin() as conn:
            conn.exec_driver_sql(
                f"CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
            )
        from agent_dispatcher.persistence.tables import metadata

        db = Database(
            parsed.set(database=name).render_as_string(hide_password=False),
            create_schema=True,
        )
        metadata.create_all(db.engine)
    else:
        db = Database(f"sqlite:///{tmp_path}/pool.db")
    yield db
    db.close()
    if url:
        with engine.begin() as conn:
            conn.exec_driver_sql(f"DROP DATABASE `{name}`")
        engine.dispose()


def service_for(pool_db, config):
    service = RunService(pool_db, pool_config(config))
    service.pool.registry.apply(initial_change())
    return service


def enqueue(service, run_spec, suffix, model="model-a"):
    spec = run_spec.model_copy(
        update={"run_id": f"pool/{suffix}", "llm_model_id": model}
    )
    service.create(spec, client_id="cyber-agent")
    return spec


def claim(service, replica="single-process"):
    for _ in range(4):
        result = service.claim_next(replica)
        if result:
            return result
    return None


def occupancy(db):
    with db.connection() as conn:
        return dict(conn.execute(select(llm_keys.c.key_id, llm_keys.c.in_use)).all())


def release_reserved(service, claimed):
    assert service.pool.close_launches(claimed.run_id, claimed.attempt)
    return service.pool.stopped(claimed.run_id, claimed.attempt, confirmed=True)


def key_change(service, key_id="key-a", **values):
    key = next(k for k in service.pool.registry.view().keys if k.key_id == key_id)
    data = {
        k: getattr(key, k)
        for k in ("key_id", "display_name", "base_url", "concurrency_limit", "enabled")
    }
    return LlmConfigChange.model_validate(
        dict(
            expected_version=service.pool.registry.snapshot.version,
            keys=[data | values],
        )
    )


