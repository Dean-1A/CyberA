"""步骤2真实红测：不得通过 skip/xfail 或兼容 YAML 路由绕过。"""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import func, select

from agent_dispatcher.llm.capacity import capacity
from agent_dispatcher.llm.pool import LlmPool
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import llm_key_leases, llm_keys
from tests.unit.llm.test_schema_recovery import graph_db as graph_db
from tests.unit.llm.test_schema_recovery import seed_run


def test_database_routes_use_logical_model_not_worker(graph_db, config):
    pool = LlmPool(graph_db, config)
    route = pool.route("pi-primary", "Y")
    assert route["model_id"] == "Y"
    assert {b["key_id"] for b in route["bindings"]} == {"A", "B"}
    assert all(b["binding_revision"] == 1 for b in route["bindings"])


def test_shared_keys_never_exceed_two_plus_three_under_contention(graph_db, config):
    pool = LlmPool(graph_db, config)
    with graph_db.transaction() as conn:
        for i in range(48):
            seed_run(conn, f"run-{i}")

    def reserve(i):
        key = "A" if i % 2 == 0 else "B"
        model = (
            ("X" if i % 4 == 0 else "Y") if key == "A" else ("Y" if i % 4 == 1 else "Z")
        )
        route = dict(
            model_id=model,
            api="openai-responses",
            bindings=[dict(key_id=key, upstream_model=model, binding_revision=1)],
        )
        with graph_db.transaction() as conn:
            return pool.reserve(
                conn,
                f"run-{i}",
                1,
                route,
                key,
                "process-test",
                utcnow() + timedelta(seconds=120),
            )

    with ThreadPoolExecutor(max_workers=12) as executor:
        assert sum(executor.map(reserve, range(48))) == 5
    with graph_db.connection() as conn:
        assert dict(
            conn.execute(select(llm_keys.c.key_id, llm_keys.c.in_use)).all()
        ) == {"A": 2, "B": 3}
        assert (
            conn.execute(select(func.count()).select_from(llm_key_leases)).scalar_one()
            == 5
        )


def test_capacity_deduplicates_keys_across_models(graph_db, config):
    pool = LlmPool(graph_db, config)
    result = capacity(pool, "cyber-agent")
    assert result.ready
    assert result.key_capacity == 5
    assert result.effective_capacity == 5
    assert result.effective_available == 5
    assert {m.llm_model_id: m.key_capacity for m in result.models} == {
        "X": 2,
        "Y": 5,
        "Z": 3,
    }
