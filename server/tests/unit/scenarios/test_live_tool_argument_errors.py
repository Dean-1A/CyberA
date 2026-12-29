"""Actual observation argument errors must be actionable at the callback boundary."""

from types import SimpleNamespace

import jsonschema
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cyber_agent.api.errors import install_errors
from cyber_agent.scenarios.investigation import live_tools, repository
from cyber_agent.scenarios.investigation.assets.models import RecordObservations


@pytest.fixture
def callback(monkeypatch):
    def invoke(self, body):
        RecordObservations.model_validate(body.arguments)
        return {"accepted": True}

    monkeypatch.setattr(live_tools.LiveToolService, "invoke", invoke)
    app = FastAPI()
    install_errors(app)
    app.include_router(live_tools.create_router(lambda: object(), "callback", "test"))
    with TestClient(app) as client:
        yield client


def invocation(observation):
    return {
        "run_id": "run-1",
        "correlation": {"project_id": "project-1", "scenario": "dast"},
        "attempt": 1,
        "tool_call_id": "call-1",
        "tool_name": "record_observations",
        "arguments": {"observations": [observation]},
    }


HEADERS = {"Authorization": "Bearer callback", "X-Dispatcher-Namespace": "test"}


@pytest.mark.parametrize(
    "observation,reason",
    [
        (
            {
                "client_ref": "ep",
                "kind": "endpoint",
                "target": "https://example.test/api",
                "summary": "PRIVATE_TARGET_SECRET",
            },
            "endpoint needs a method",
        ),
        (
            {
                "client_ref": "origin",
                "kind": "web_origin",
                "target": "https://example.test",
                "method": "GET",
                "summary": "PRIVATE_TARGET_SECRET",
            },
            "method/port/transport do not apply",
        ),
    ],
)
def test_callback_reports_real_kind_errors_without_echoing_arguments(
    callback, observation, reason
):
    response = callback.post(
        "/internal/dispatcher/tool", json=invocation(observation), headers=HEADERS
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "http_422"
    assert "invalid_arguments" in error["message"]
    assert "observations.0" in error["message"]
    assert reason in error["message"]
    assert "PRIVATE_TARGET_SECRET" not in response.text
    assert "input_value" not in response.text


@pytest.mark.parametrize(
    "observation,reason",
    [
        (
            {
                "client_ref": "origin",
                "kind": "web_origin",
                "target": "https://example.test/path",
                "summary": "test",
            },
            "must not contain an endpoint path",
        ),
        (
            {
                "client_ref": "service",
                "kind": "service",
                "target": "example.test:443/tcp",
                "port": 443,
                "transport": "tcp",
                "summary": "test",
            },
            "supply a hostname",
        ),
    ],
)
def test_identity_normalization_error_is_an_argument_error(
    callback, monkeypatch, observation, reason
):
    from cyber_agent.scenarios.investigation.assets import service

    def invoke(self, body):
        # This uses the real validation/normalization path; malformed identities
        # must fail before any database write or tool receipt is attempted.
        return service.record_observations(
            None,
            SimpleNamespace(require_capability=lambda _: None),
            None,
            1,
            body.arguments,
        )

    monkeypatch.setattr(live_tools.LiveToolService, "invoke", invoke)
    response = callback.post(
        "/internal/dispatcher/tool", json=invocation(observation), headers=HEADERS
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "http_422"
    assert "invalid_arguments" in error["message"]
    assert "observations.0" in error["message"]
    assert reason in error["message"]


def test_business_conflict_keeps_409(callback, monkeypatch):
    def invoke(self, body):
        raise repository.SolvingConflict("Run belongs to an obsolete Goal or Intent")

    monkeypatch.setattr(live_tools.LiveToolService, "invoke", invoke)
    response = callback.post(
        "/internal/dispatcher/tool", json=invocation({}), headers=HEADERS
    )
    assert response.status_code == 409
    assert "obsolete Goal or Intent" in response.json()["error"]["message"]


def test_frozen_schema_error_keeps_field_and_required_property(callback, monkeypatch):
    def invoke(self, body):
        jsonschema.validate(
            body.arguments,
            {
                "type": "object",
                "properties": {
                    "observations": {
                        "type": "array",
                        "items": {"type": "object", "required": ["method"]},
                    }
                },
            },
        )

    monkeypatch.setattr(live_tools.LiveToolService, "invoke", invoke)
    response = callback.post(
        "/internal/dispatcher/tool", json=invocation({}), headers=HEADERS
    )
    assert response.status_code == 422
    message = response.json()["error"]["message"]
    assert "observations.0" in message and "method" in message


@pytest.mark.parametrize(
    "headers,status", [({}, 401), ({**HEADERS, "X-Dispatcher-Namespace": "other"}, 409)]
)
def test_callback_authorization_still_precedes_tool_execution(
    callback, monkeypatch, headers, status
):
    def invoke(self, body):
        pytest.fail("Unauthorized request must not execute a tool")

    monkeypatch.setattr(live_tools.LiveToolService, "invoke", invoke)
    response = callback.post(
        "/internal/dispatcher/tool", json=invocation({}), headers=headers
    )
    assert response.status_code == status
