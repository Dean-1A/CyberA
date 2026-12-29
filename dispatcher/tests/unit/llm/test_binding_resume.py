"""停用/启用绑定不应改变冻结的请求模型身份。"""

from dispatcher_contracts.registry import LlmConfigChange

from tests.fixtures.llm_pool import pool_db as pool_db
from tests.fixtures.llm_pool import service_for


def test_reenable_binding_preserves_frozen_route(pool_db, config):
    service = service_for(pool_db, config)
    pool = service.pool
    route = pool.route("pi-primary", "model-b")
    assert pool.candidates(route) == ["key-a"]
    for enabled in (False, True):
        pool.registry.apply(
            LlmConfigChange.model_validate(
                {
                    "expected_version": pool.registry.view().version,
                    "bindings": [
                        {
                            "key_id": "key-a",
                            "model_id": "model-b",
                            "upstream_model": "model-b",
                            "enabled": enabled,
                        }
                    ],
                }
            )
        )
        assert pool.candidates(route) == (["key-a"] if enabled else [])
