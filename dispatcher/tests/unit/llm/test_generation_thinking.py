"""Direct generation must match the existing pinned-Pi wire expectations."""

import json
from types import SimpleNamespace

import anyio
import httpx
import pytest

from agent_dispatcher.llm import streaming
from agent_dispatcher.llm.generation import GenerateRequest, prepare_request
from tests.unit.agents.test_pi_model_compat import (
    test_provider_effort_reaches_real_pi_wire as pi_wire_test,
)

# Reuse the established provider cases, without launching Pi or a gateway.
PI_CASES = pi_wire_test.pytestmark[0].args[1]
FIELDS = {
    "thinking",
    "reasoning",
    "reasoning_effort",
    "enable_thinking",
    "output_config",
}


def payload_for(api, model, thinking, max_tokens=32768):
    return prepare_request(
        {"api": api, "thinking": thinking, "max_tokens": max_tokens},
        {"upstream_model": model, "base_url": "https://gateway.test/v1"},
        "test-secret",
        GenerateRequest(model_id="registry-alias", system_prompt="s", user_message="u"),
    )[3]


@pytest.mark.parametrize("api,model,thinking,expected", PI_CASES)
def test_generation_matches_pi_provider_cases(api, model, thinking, expected):
    payload = payload_for(api, model, thinking)
    for field, value in expected.items():
        assert payload[field] == value
    if model in {"glm-5", "qwen3.8-max"}:
        assert "reasoning_effort" not in payload


@pytest.mark.parametrize(
    "api,model,thinking,expected",
    [
        ("openai-completions", "gpt-5.4", "off", {"reasoning_effort": "none"}),
        ("openai-completions", "gpt-5.4", "max", {"reasoning_effort": "max"}),
        ("openai-responses", "gpt-5.4", "off", {"reasoning": {"effort": "none"}}),
        ("openai-completions", "vendor/QWEN3_8-max", "off", {"enable_thinking": False}),
        (
            "openai-completions",
            "kivy-deepseek-v4_1-flash",
            "off",
            {"thinking": {"type": "disabled"}},
        ),
        (
            "anthropic-messages",
            "glm-5.3",
            "off",
            {"thinking": {"type": "disabled"}},
        ),
        (
            "anthropic-messages",
            "glm-5.3",
            "high",
            {"thinking": {"type": "enabled", "budget_tokens": 16384}},
        ),
    ],
)
def test_explicit_off_alias_and_legacy_budget(api, model, thinking, expected):
    payload = payload_for(api, model, thinking)
    assert {k: v for k, v in payload.items() if k in FIELDS} == expected


@pytest.mark.parametrize("api,model,thinking,expected", PI_CASES)
def test_stream_uses_same_provider_mapping_and_releases_on_error(
    monkeypatch, api, model, thinking, expected
):
    released = []
    pool = SimpleNamespace(
        redaction_patterns=lambda: {"test-secret"}, release_direct=released.append
    )
    monkeypatch.setattr(
        streaming,
        "reserve_generation",
        lambda *args: (
            {"api": api, "thinking": thinking, "max_tokens": 32768},
            (
                "lease",
                {"upstream_model": model, "base_url": "https://gateway.test/v1"},
                "test-secret",
            ),
        ),
    )

    def handler(request):
        payload = json.loads(request.content)
        assert payload["stream"] is True
        for field, value in expected.items():
            assert payload[field] == value
        return httpx.Response(503, text="test-secret")

    monkeypatch.setattr(
        streaming,
        "async_http_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    async def run():
        events = [
            json.loads(event)
            async for event in streaming.generate_events(
                pool,
                "client",
                GenerateRequest(model_id="alias", system_prompt="s", user_message="u"),
            )
        ]
        assert events[-1]["status_code"] == 502
        assert "test-secret" not in json.dumps(events)
        assert released == ["lease"]

    anyio.run(run)


def test_legacy_thinking_budget_preserves_answer_room():
    payload = payload_for("anthropic-messages", "glm-5.3", "max", 4096)
    assert payload["max_tokens"] == 4096
    assert payload["thinking"] == {"type": "enabled", "budget_tokens": 3072}


def test_legacy_thinking_rejects_impossible_budget():
    with pytest.raises(ValueError):
        payload_for("anthropic-messages", "glm-5.3", "high", 1024)
