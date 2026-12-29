from unittest.mock import Mock

import pytest
from dispatcher_contracts import ResultCallback, ResultSubmission, canonical_sha256
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cyber_agent.api.errors import install_errors
from cyber_agent.api.routes.dispatcher_callbacks import create_callback_router
from cyber_agent.core.errors import (
    AuthenticationFailure,
    DependencyFailure,
    DependencyUnavailable,
    InvalidInput,
    PayloadTooLarge,
    PermissionDenied,
    ResourceExpired,
    ResourceMissing,
    StateConflict,
    StorageExhausted,
)
from cyber_agent.core.projects.models import (
    ProjectCapabilityUnavailable,
    ProjectNotFound,
)
from cyber_agent.core.runs.repository import RunConflict, RunNotFound


@pytest.mark.parametrize(
    "failure,status",
    [
        (AuthenticationFailure, 401),
        (PermissionDenied, 403),
        (ResourceMissing, 404),
        (StateConflict, 409),
        (ResourceExpired, 410),
        (PayloadTooLarge, 413),
        (InvalidInput, 422),
        (DependencyFailure, 502),
        (DependencyUnavailable, 503),
        (StorageExhausted, 507),
    ],
)
def test_service_failures_preserve_public_http_errors(failure, status):
    app = FastAPI()
    install_errors(app)

    @app.get("/failure")
    def fail():
        raise failure("unchanged service message")

    with TestClient(app) as client:
        response = client.get("/failure")
    assert response.status_code == status
    assert response.json() == {
        "error": {
            "code": f"http_{status}",
            "message": "unchanged service message",
        }
    }


def test_browser_failure_code_survives_the_http_boundary():
    class BrowserFailure(StateConflict):
        code = "browser_result_unknown"

    app = FastAPI()
    install_errors(app)

    @app.get("/browser")
    def fail():
        raise BrowserFailure("浏览器操作结果待确认")

    with TestClient(app) as client:
        response = client.get("/browser")
    assert response.status_code == 409
    assert response.json() == {
        "error": {
            "code": "browser_result_unknown",
            "message": "浏览器操作结果待确认",
        }
    }


@pytest.mark.parametrize(
    "failure,namespace,status,code,message",
    [
        (RunNotFound, "default", 404, "callback_result_missing", "business error"),
        (ProjectNotFound, "default", 404, "callback_result_missing", "business error"),
        (RunConflict, "default", 409, "callback_result_conflict", "business error"),
        (ProjectCapabilityUnavailable, "default", 503, "http_503", "business error"),
        (None, "other", 409, "http_409", "Dispatcher namespace mismatch"),
    ],
)
def test_result_transport_distinguishes_business_and_transport_errors(
    failure, namespace, status, code, message
):
    result = ResultSubmission(tool_name="submit", arguments={})
    body = ResultCallback(
        delivery_id="delivery",
        run_id="run",
        attempt=1,
        submission_id="submission",
        correlation={
            "project_id": "proj_" + "a" * 32,
            "scenario": "dast",
            "task_kind": "execute",
        },
        payload_sha256=canonical_sha256(result),
        result=result,
    )
    service = Mock()
    if failure is not None:
        service.receive.side_effect = failure(message)
    app = FastAPI()
    install_errors(app)
    app.include_router(create_callback_router(service, "callback"))
    with TestClient(app) as client:
        response = client.post(
            "/internal/dispatcher/result",
            json=body.model_dump(mode="json"),
            headers={
                "Authorization": "Bearer callback",
                "X-Dispatcher-Namespace": namespace,
            },
        )
    assert response.status_code == status
    assert response.json() == {
        "error": {
            "code": code,
            "message": message,
        }
    }
    if failure is None:
        service.receive.assert_not_called()
    else:
        service.receive.assert_called_once()
