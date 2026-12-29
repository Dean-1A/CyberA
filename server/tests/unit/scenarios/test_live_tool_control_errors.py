"""Nested Dispatcher callbacks must keep upstream rejections business-visible."""

from types import SimpleNamespace

import httpx
import pytest

from cyber_agent.scenarios.investigation.live_tools import dispatch_control


def _invocation(name, **arguments):
    return SimpleNamespace(tool_name=name, arguments=arguments)


def _target():
    return SimpleNamespace(
        run_id="run-1",
        status="running",
        attempts=[SimpleNamespace(attempt=1)],
    )


def _coordinator(handler):
    client = httpx.Client(
        transport=httpx.MockTransport(handler), base_url="http://dispatcher.test"
    )
    return SimpleNamespace(client=SimpleNamespace(
        get_events=lambda run_id, limit=50: _call(client, "GET", f"/v1/runs/{run_id}/events"),
        enqueue_control=lambda run_id, kind, message, expected_attempt=None: _call(
            client,
            "POST",
            f"/v1/runs/{run_id}/control",
            json={"kind": kind, "message": message},
        ),
    ))


def _call(client, method, path, **kwargs):
    response = client.request(method, path, **kwargs)
    response.raise_for_status()
    return response.json()


def test_control_rejection_surfaces_as_value_error_with_dispatcher_detail():
    def handler(request):
        return httpx.Response(
            409, json={"detail": "Run is no longer accepting control"}
        )

    coordinator = _coordinator(handler)
    with pytest.raises(ValueError) as excinfo:
        dispatch_control(
            coordinator,
            _invocation("steer_work", run_id="run-1", message="stop please"),
            _target(),
        )
    message = str(excinfo.value)
    assert "HTTP 409" in message
    assert "Run is no longer accepting control" in message


def test_transport_failure_is_not_translated_into_a_business_error():
    def handler(request):
        raise httpx.ConnectError("refused")

    coordinator = _coordinator(handler)
    # Transport errors must keep bubbling as httpx errors so the global
    # upstream handler (502 upstream_unavailable) stays in charge.
    with pytest.raises(httpx.HTTPError) as excinfo:
        dispatch_control(
            coordinator,
            _invocation("stop_work", run_id="run-1", reason="done"),
            _target(),
        )
    assert not isinstance(excinfo.value, httpx.HTTPStatusError)


def test_successful_control_returns_queued_receipt():
    def handler(request):
        return httpx.Response(200, json={"id": "ctl-1", "kind": "steer"})

    coordinator = _coordinator(handler)
    value = dispatch_control(
        coordinator,
        _invocation("steer_work", run_id="run-1", message="adjust course"),
        _target(),
    )
    assert value == {"queued": True, "id": "ctl-1", "kind": "steer"}
