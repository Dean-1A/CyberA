import json

import httpx
import pytest
from sqlalchemy import insert, select

from agent_dispatcher.approvals import EgressClassifier
from agent_dispatcher.config import ApprovalClassifierConfig
from agent_dispatcher.llm import generation
from agent_dispatcher.llm.pool import LlmPool
from agent_dispatcher.llm.registry import ModelRegistry
from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import llm_binding_faults, llm_key_leases
from tests.fixtures.llm_pool import SECRET_B, initial_change, occupancy

ANALYSIS = json.dumps(
    {"external": True, "reason": "用途：读取健康状态。读写：只读。影响：一次网络请求。"}
)


def registry_classifier(database, config, model_id="model-c", thinking="off"):
    registry = ModelRegistry(database, config)
    change = initial_change()
    change.models[2] = change.models[2].model_copy(update={"thinking": thinking})
    registry.apply(
        change.model_copy(update={"expected_version": registry.snapshot.version})
    )
    if model_id is not None:
        config = config.model_copy(
            update={
                "approval_classifier": ApprovalClassifierConfig(registry_model=model_id)
            }
        )
    return EgressClassifier(config, pool=LlmPool(database, config))


def test_registry_classifier_leases_quota_and_follows_model_effort(
    database, config, monkeypatch
):
    classifier = registry_classifier(database, config, thinking="low")
    calls = []

    class Transport(httpx.MockTransport):
        def close(self):
            # Quota is held until the transport is closed.
            assert occupancy(database)["key-b"] == 1
            super().close()

    def handle(request):
        body = json.loads(request.content)
        calls.append(body)
        assert occupancy(database)["key-b"] == 1
        assert request.headers["Authorization"] == "Bearer " + SECRET_B
        assert str(request.url) == "https://gateway.test/v1/responses"
        assert body["model"] == "model-c"
        assert body["reasoning"] == {"effort": "low"}
        return httpx.Response(
            200,
            json={
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": ANALYSIS}],
                    }
                ],
            },
        )

    monkeypatch.setattr(
        generation, "http_client", lambda: httpx.Client(transport=Transport(handle))
    )
    result = classifier.classify("bash", "python3 probe.py", client_id="cyber-agent")
    assert len(calls) == 1
    assert result.external is True
    assert "健康状态" in result.reason
    assert occupancy(database)["key-b"] == 0
    with database.connection() as conn:
        lease = conn.execute(select(llm_key_leases)).mappings().one()
    assert lease["state"] == "released"
    assert lease["process_ref"]["client_id"] == "cyber-agent"


@pytest.mark.parametrize("model_id", ["model-c", "model-ghost"])
def test_unroutable_registry_model_stays_conservative_without_calling(
    database, config, monkeypatch, model_id
):
    classifier = registry_classifier(database, config, model_id)
    with database.transaction() as conn:
        conn.execute(
            insert(llm_binding_faults).values(
                key_id="key-b",
                model_id="model-c",
                binding_revision=1,
                credential_version=1,
                state="quota_exhausted",
                state_revision=1,
                fault_json="{}",
                run_id="unrelated",
                attempt=1,
                created_at=utcnow(),
                updated_at=utcnow(),
            )
        )

    def unexpected():
        raise AssertionError("must not reach the gateway")

    monkeypatch.setattr(generation, "http_client", unexpected)
    result = classifier.classify("bash", "curl https://example.invalid")
    assert result.external is True and result.requires_approval is True
    assert model_id in result.reason
    assert occupancy(database)["key-b"] == 0


def test_run_model_pool_wins_and_falls_through_unroutable_models(
    database, config, monkeypatch
):
    # No static approval_classifier: the Run's model-center pool alone enables it.
    classifier = registry_classifier(database, config, model_id=None)
    assert classifier.config is None
    calls = []

    def handle(request):
        calls.append(json.loads(request.content)["model"])
        return httpx.Response(
            200,
            json={
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": ANALYSIS}],
                    }
                ],
            },
        )

    monkeypatch.setattr(
        generation,
        "http_client",
        lambda: httpx.Client(transport=httpx.MockTransport(handle)),
    )
    result = classifier.classify(
        "bash",
        "curl https://example.invalid",
        client_id="cyber-agent",
        model_ids=["model-ghost", "model-c"],
    )
    assert calls == ["model-c"]
    assert "健康状态" in result.reason
    assert occupancy(database)["key-b"] == 0
