import json

import httpx
import pytest
from dispatcher_contracts import ApprovalClassification, ApprovalStatus

from agent_dispatcher.approvals import EgressClassifier
from agent_dispatcher.config import ApprovalClassifierConfig
from tests.unit.approvals.test_approvals import create_claim, request_body


def configured(config, api="openai-completions"):
    return config.model_copy(
        update={
            "approval_classifier": ApprovalClassifierConfig(
                api=api,
                base_url="https://model.test/v1",
                api_key="test-key",
                model="test-model",
                timeout_seconds=5,
            )
        }
    )


@pytest.mark.parametrize("api", ["anthropic", "openai-completions"])
def test_classifier_uses_configured_protocol_and_explains_command(config, api):
    def handler(request):
        payload = json.loads(request.content)
        assert request.url.host == "model.test"
        assert "/v1/v1/" not in request.url.path
        assert payload["model"] == "test-model"
        assert "curl" in payload["messages"][-1]["content"]
        sent = json.loads(payload["messages"][-1]["content"])
        assert (
            sent["execution_context"]["events"][0]["content"] == "previous tool failed"
        )
        analysis = json.dumps(
            {
                "external": True,
                "requires_approval": True,
                "reason": "操作：GET。\n目标：https://example.invalid。\n影响：发送请求。\n核对建议：确认授权。",
            }
        )
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": analysis}, "finish_reason": "stop"}]
            }
            if api == "openai-completions"
            else {
                "content": [{"type": "text", "text": analysis}],
                "stop_reason": "end_turn",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = EgressClassifier(configured(config, api), client=client).classify(
            "bash",
            "curl https://example.invalid",
            context={"events": [{"content": "previous tool failed"}]},
        )
    assert result.external
    assert "核对建议" in result.reason


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"choices": []},
        {"choices": [{"message": {"content": "not-json"}}]},
        {
            "choices": [
                {"message": {"content": '{"external":"false","reason":"local"}'}}
            ]
        },
    ],
)
def test_malformed_analysis_never_allows_execution(config, payload):
    with httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
    ) as client:
        result = EgressClassifier(configured(config), client=client).classify(
            "bash", "python unknown.py"
        )
    assert result.external
    assert "不自动放行" in result.reason


def test_openai_classifier_can_disable_reasoning_budget(config):
    configured_model = configured(config)
    configured_model.approval_classifier.disable_thinking = True

    def handler(request):
        assert json.loads(request.content)["thinking"] == {"type": "disabled"}
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"content": '{"external":true,"reason":"人工核对"}'},
                        "finish_reason": "stop",
                    }
                ]
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert (
            EgressClassifier(configured_model, client=client)
            .classify("bash", "curl https://example.invalid")
            .reason
            == "人工核对"
        )


def test_classifier_timeout_fails_closed(config):
    def timeout(request):
        raise httpx.ReadTimeout("unavailable", request=request)

    with httpx.Client(transport=httpx.MockTransport(timeout)) as client:
        result = EgressClassifier(configured(config), client=client).classify(
            "bash", "unknown"
        )
    assert result.external


@pytest.mark.parametrize("static,models", [(True, []), (False, ["model-b"])])
def test_request_persists_ai_analysis_but_never_approves(
    database, config, run_spec, static, models
):
    # The Run's model-center pool enables analysis without a static config.
    config = configured(config) if static else config
    run_spec = run_spec.model_copy(update={"approval_model_ids": models})
    runs, run, claim, service = create_claim(database, config, run_spec)

    class Analyzer:
        def configured(self, model_ids=()):
            assert list(model_ids) == models
            return True

        def classify(
            self, tool, command, *, context=None, client_id=None, model_ids=()
        ):
            assert context["source"] == "dispatcher_execution_log"
            assert client_id == "cyber-agent"
            assert list(model_ids) == models
            # A low-risk AI opinion cannot bypass a request that needs human approval.
            return ApprovalClassification(
                external=False, reason="操作：读取公开页面。核对建议：确认授权。"
            )

    approval = service.request(
        claim.approval_token, request_body(), classifier=Analyzer()
    )
    assert approval.status is ApprovalStatus.PENDING
    assert "AI 审批分析" in approval.audit_reason
    assert "确认授权" in service.get_for_client("cyber-agent", approval.id).audit_reason
    assert approval.rationale == "inspect public documentation"


def test_request_without_any_classifier_keeps_executor_reason(
    database, config, run_spec
):
    _, _, claim, service = create_claim(database, config, run_spec)
    approval = service.request(
        claim.approval_token, request_body(), classifier=EgressClassifier(config)
    )
    assert approval.audit_reason == "explicit curl"


def test_readonly_classification_skips_approval(config):
    from agent_dispatcher.approvals import EgressClassifier

    def handler(request):
        analysis = json.dumps(
            {
                "external": True,
                "requires_approval": True,
                "closed_answers": {
                    "external_network": "yes",
                    "read_only": "yes",
                    "mutates_state": "no",
                    "destructive_or_dos": "no",
                    "credentials_or_acl": "no",
                    "policy_violation": "no",
                },
                "reason": "推断用途：报告 Step1 布尔对照。\n范围：授权范围内。",
            }
        )
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": analysis}, "finish_reason": "stop"}]
            },
        )

    cfg = config.model_copy(
        update={
            "approval_classifier": ApprovalClassifierConfig(
                api="openai-completions",
                base_url="https://model.test/v1",
                api_key="test-key",
                model="test-model",
                timeout_seconds=5,
            )
        }
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = EgressClassifier(cfg, client=client).classify(
            "bash", "curl -s https://example.invalid/api/poc"
        )
    assert result.external is True
    assert result.requires_approval is False


@pytest.mark.parametrize(
    "analysis",
    [
        {"external": True, "reason": "只读探测。"},
        # Without closed_answers the model's own waiver is not trusted.
        {"external": True, "requires_approval": False, "reason": "只读探测。"},
    ],
)
def test_reply_without_closed_answers_requires_approval(config, analysis):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": json.dumps(analysis)}, "finish_reason": "stop"}
                ]
            },
        )

    cfg = config.model_copy(
        update={
            "approval_classifier": ApprovalClassifierConfig(
                api="openai-completions",
                base_url="https://model.test/v1",
                api_key="test-key",
                model="test-model",
                timeout_seconds=5,
            )
        }
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = EgressClassifier(cfg, client=client).classify(
            "bash", "curl -s -X POST https://example.invalid/api -d x=1"
        )
    assert result.requires_approval is True


def test_registry_model_rejects_mixed_static_credentials(config):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        config.model_copy(
            update={
                "approval_classifier": ApprovalClassifierConfig(
                    registry_model="model_luna",
                    base_url="http://registry.test/v1",
                    api_key="double-key",
                )
            }
        )
