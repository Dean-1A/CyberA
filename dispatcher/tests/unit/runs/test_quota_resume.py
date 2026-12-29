import json

import pytest
from dispatcher_contracts.registry import LlmConfigChange
from sqlalchemy import select

from agent_dispatcher.persistence.tables import agent_runs
from agent_dispatcher.runs.rows import DispatcherStateError
from tests.fixtures.llm_pool import claim, enqueue, release_reserved, service_for
from tests.fixtures.llm_pool import pool_db as pool_db
from tests.unit.runs.test_binding_faults import fail_quota


def replacement(service, parent, api="openai-completions", context=10000):
    service.pool.registry.apply(
        LlmConfigChange.model_validate(
            dict(
                expected_version=service.pool.registry.view().version,
                models=[
                    dict(
                        model_id="replacement",
                        display_name="replacement",
                        api=api,
                        context_window=context,
                        max_tokens=1000,
                        thinking="off",
                    )
                ],
                bindings=[
                    dict(
                        key_id="key-b",
                        model_id="replacement",
                        upstream_model="new-upstream",
                    )
                ],
            )
        )
    )
    return parent.model_copy(
        update={
            "run_id": "pool/replacement",
            "llm_model_id": "replacement",
            "resume_session_from": parent.run_id,
        }
    )


@pytest.mark.parametrize(
    "api", ["openai-responses", "openai-completions", "anthropic-messages"]
)
def test_quota_resume_freezes_new_route_preserves_origin_and_stop_gate(
    pool_db, config, run_spec, api
):
    service = service_for(pool_db, config)
    parent = enqueue(service, run_spec, "parent", "model-b")
    first = claim(service)
    assert fail_quota(service, first).status == "failed"
    child = replacement(service, parent, api)
    service.create(child, client_id="cyber-agent")
    assert claim(service) is None, "Old lease has no exit proof yet"
    assert release_reserved(service, first)
    second = claim(service)
    assert second.spec.run_id == child.run_id
    assert second.llm_route["model_id"] == "replacement"
    assert second.llm_route["api"] == api
    assert second.llm_key_id == "key-b"
    assert service.pool.profile(second).env["PI_MODEL"] == "new-upstream"
    with pool_db.connection() as conn:
        rows = {r["id"]: r for r in conn.execute(select(agent_runs)).mappings()}
    assert rows[child.run_id]["llm_session_origin"] == parent.run_id
    assert rows[child.run_id]["llm_session_json"] is None
    assert json.loads(rows[parent.run_id]["llm_route_json"])["model_id"] == "model-b"
    sibling = child.model_copy(update={"run_id": "pool/sibling"})
    service.create(sibling, client_id="cyber-agent")
    assert claim(service) is None, "Single writer across the whole session origin"


def test_smaller_context_is_rejected_not_silently_new_session(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    parent = enqueue(service, run_spec, "parent", "model-b")
    fail_quota(service, claim(service))
    child = replacement(service, parent, context=9000)
    with pytest.raises(DispatcherStateError, match="input context budget"):
        service.create(child, client_id="cyber-agent")


def test_failed_parent_allows_cross_model_resume(pool_db, config, run_spec):
    """Business-layer stuck-model rotation resumes the session on another model."""
    service = service_for(pool_db, config)
    parent = enqueue(service, run_spec, "parent", "model-b")
    service.fail_attempt(
        claim(service),
        error_code="worker_process_failed",
        detail="shell failure",
        retryable=False,
    )
    child = replacement(service, parent)
    service.create(child, client_id="cyber-agent")
    with pool_db.connection() as conn:
        rows = {r["id"]: r for r in conn.execute(select(agent_runs)).mappings()}
    assert rows[child.run_id]["llm_session_origin"] == parent.run_id


def test_running_parent_still_requires_identical_model(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    parent = enqueue(service, run_spec, "parent", "model-b")
    claim(service)
    child = replacement(service, parent)
    with pytest.raises(DispatcherStateError, match="identical model"):
        service.create(child, client_id="cyber-agent")
