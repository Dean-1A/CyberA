import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.api import create_app
from agent_dispatcher.llm.secrets import CredentialCipher
from agent_dispatcher.persistence import agent_run_events, approval_requests
from agent_dispatcher.runs.timeline import MAX_EVENT_CONTENT
from tests.fixtures.executor import parse_events
from tests.fixtures.llm_pool import (
    SECRET_A,
    claim,
    enqueue,
    key_change,
    service_for,
)
from tests.fixtures.llm_pool import (
    pool_db as pool_db,
)


def rotate_for_test(service, secret):
    service.pool.registry.apply(key_change(service, enabled=False))
    service.pool.registry.apply(key_change(service, api_key=secret, enabled=True))


@pytest.mark.parametrize("event_type", ["tool_execution_start", "tool_execution_end"])
@pytest.mark.parametrize("pre_redact", [False, True])
def test_real_pi_json_event_database_api_secret_redaction(
    pool_db, config, run_spec, event_type, pre_redact
):
    service = service_for(pool_db, config)
    secret = 'local-only-quote-"-backslash-\\\\-unicode-密钥-long'
    rotate_for_test(service, secret)
    enqueue(service, run_spec, "escaped", "model-b")
    current = claim(service)
    event = dict(
        type=event_type,
        toolCallId="call",
        toolName="bash",
        args={"command": secret},
        result={"content": [{"type": "text", "text": secret}]},
    )
    stdout = json.dumps(event) + "\n"
    driver = PiDriver()
    events = (
        driver.event_parser(None, redact_data=service.pool.redact_data).feed(stdout, "")
        if pre_redact
        else parse_events(driver, stdout, "")
    )
    service.append_events(current.run_id, 1, current.token, events)
    with pool_db.connection() as conn:
        stored = conn.execute(select(agent_run_events.c.content)).scalar_one()
    assert secret not in str(json.loads(stored)) and "[REDACTED]" in stored
    with TestClient(create_app(service.config, database=pool_db)) as client:
        response = client.get(
            f"/v1/runs/{current.run_id}/events",
            headers={"Authorization": "Bearer client-secret"},
        )
    assert response.status_code == 200
    assert json.loads(response.json()["events"][0]["content"]) == json.loads(stored)


def test_pi_structured_secret_redacted_before_truncation(pool_db, config):
    service = service_for(pool_db, config)
    parser = PiDriver().event_parser(None, redact_data=service.pool.redact_data)
    event = {
        "type": "tool_execution_end",
        "result": {"text": "x" * (MAX_EVENT_CONTENT - 30) + SECRET_A},
    }
    output = parser.feed(json.dumps(event) + "\n", "")[0].content
    assert "local-test-credential" not in output
    assert "[REDACTED]" in output


@pytest.mark.parametrize("protected", ["key", "fingerprint", "escaped"])
def test_approval_secret_never_reaches_classifier_or_database(
    pool_db, config, run_spec, monkeypatch, protected
):
    from agent_dispatcher.approvals.classifier import EgressClassifier

    service = service_for(pool_db, config)
    secret = 'local-only-approval-"-\\\\-credential-long'
    rotate_for_test(service, secret)
    enqueue(service, run_spec, "approval", "model-b")
    current = claim(service)
    value = {
        "key": secret,
        "fingerprint": CredentialCipher.fingerprint(secret),
        "escaped": json.dumps(secret)[1:-1],
    }[protected]

    def forbidden(*args):
        raise AssertionError("protected payload reached classifier")

    monkeypatch.setattr(EgressClassifier, "classify", forbidden)
    headers = {"Authorization": f"Bearer {current.approval_token}"}
    with TestClient(create_app(service.config, database=pool_db)) as client:
        for field in ["tool", "command", "rationale", "audit_reason", "tool_call_id"]:
            body = {
                "tool": "bash",
                "command": "echo local",
                "tool_call_id": "call",
                field: value,
            }
            response = client.post("/v1/runtime/approvals", headers=headers, json=body)
            assert response.status_code == 422
            assert value not in response.text
        for field in ["tool", "command"]:
            response = client.post(
                "/v1/runtime/approvals/classify",
                headers=headers,
                json={"tool": "bash", "command": "echo local", field: value},
            )
            assert response.status_code == 422 and value not in response.text
    with pool_db.connection() as conn:
        assert not conn.execute(select(approval_requests)).first()
