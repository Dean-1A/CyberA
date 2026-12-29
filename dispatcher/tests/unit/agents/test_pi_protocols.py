import json
from unittest.mock import Mock

import pytest
from dispatcher_contracts import canonical_json
from dispatcher_contracts.registry import LlmModelInput

from agent_dispatcher.agents.pi.driver import PiDriver


@pytest.mark.parametrize(
    "api,base,suffix",
    [
        (
            "openai-completions",
            "https://gateway.test/llm-gateway/v1/",
            "/llm-gateway/v1/chat/completions",
        ),
        (
            "openai-completions",
            "https://gateway.test/custom",
            "/custom/chat/completions",
        ),
        (
            "openai-completions",
            "https://gateway.test/api/coding/paas/v4",
            "/api/coding/paas/v4/chat/completions",
        ),
        ("openai-responses", "https://gateway.test/v1", "/v1/responses"),
        ("anthropic-messages", "https://gateway.test", "/v1/messages"),
    ],
)
def test_healthcheck_protocol_path_and_payload_match_base_url(
    monkeypatch, api, base, suffix
):
    model = LlmModelInput(
        model_id="model",
        display_name="model",
        api=api,
        context_window=10000,
        max_tokens=1000,
        thinking="off",
    )
    assert model.api == api
    for name, value in {
        "PI_API": api,
        "PI_BASE_URL": base,
        "PI_MODEL": "model",
        "PI_API_KEY": "dummy-protocol-secret",
    }.items():
        monkeypatch.setenv(name, value)
    send = Mock()
    monkeypatch.setattr("urllib.request.urlopen", send)
    command = PiDriver().healthcheck(None)
    assert "dummy-protocol-secret" not in " ".join(command)
    exec(command[2], {"__name__": "__main__"})
    request = send.call_args.args[0]
    assert request.full_url == "https://gateway.test" + suffix
    assert request.get_header("Authorization") == "Bearer dummy-protocol-secret"
    payload = json.loads(request.data)
    assert payload["model"] == "model"
    if api == "openai-responses":
        assert payload["input"] == "ping" and "messages" not in payload
    else:
        assert payload["messages"] == [{"role": "user", "content": "ping"}]
        assert payload["max_tokens"] > 0


def test_legacy_spec_without_model_id_keeps_canonical_hash(run_spec):
    from dispatcher_contracts import AgentRunSpecV1, canonical_sha256

    payload = run_spec.model_dump(mode="json")
    payload.pop("llm_model_id")
    restored = AgentRunSpecV1.model_validate(payload)
    assert restored.llm_model_id is None
    assert canonical_json(restored) == canonical_json(payload)
    assert canonical_sha256(restored) == canonical_sha256(payload)


def test_human_wait_telemetry_is_scoped_and_never_relays_secret_fields():
    driver = PiDriver()
    values = driver.parse_event(
        {
            "type": "dispatcher_human_wait", "state": "waiting",
            "request_id": "lreq-012345abcdef", "attempt": 1,
            "token": "secret-token", "reason": "secret-page-content",
        },
        driver.new_event_state(),
    )
    assert len(values) == 1 and values[0].kind == "phase"
    payload = json.loads(values[0].content)
    assert payload == {
        "phase": "human_login", "state": "waiting",
        "request_id": "lreq-012345abcdef", "attempt": 1,
    }
    assert "secret" not in values[0].content


@pytest.mark.parametrize("overrides", [{"attempt": True}, {"attempt": 0}, {"request_id": "bad id"}, {"state": "verified"}])
def test_invalid_human_wait_telemetry_is_ignored(overrides):
    driver = PiDriver()
    event = {
        "type": "dispatcher_human_wait", "state": "waiting",
        "request_id": "lreq-012345abcdef", "attempt": 1, **overrides,
    }
    assert driver.parse_event(event, driver.new_event_state()) == []
