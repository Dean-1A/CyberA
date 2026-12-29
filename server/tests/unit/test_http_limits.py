import anyio
import pytest
from fastapi.testclient import TestClient

from cyber_agent.api.middleware import BodyLimitMiddleware
from cyber_agent.app import create_app


def test_chunked_body_limit_before_application():
    called = []
    messages = iter(
        [
            {"type": "http.request", "body": b"a" * 8, "more_body": True},
            {"type": "http.request", "body": b"b" * 8, "more_body": False},
        ]
    )
    output = []

    async def app(scope, receive, send):
        called.append(True)

    async def receive():
        return next(messages)

    async def send(message):
        output.append(message)

    anyio.run(
        BodyLimitMiddleware(app, max_bytes=10),
        {"type": "http", "headers": []},
        receive,
        send,
    )
    assert not called
    assert output[0]["status"] == 413


@pytest.mark.parametrize(
    "host",
    [
        "server.example.com",
        "ca-server:8080",
        "cyber-agent.default.svc.cluster.local:8080",
        "10.0.0.12:8080",
    ],
)
@pytest.mark.parametrize("legacy_allowlist", [None, "localhost,127.0.0.1"])
def test_health_accepts_deployment_hosts(monkeypatch, host, legacy_allowlist):
    monkeypatch.setenv("CYBER_AGENT_PUBLIC_URL", "https://public.example.com")
    if legacy_allowlist is None:
        monkeypatch.delenv("CYBER_AGENT_ALLOWED_HOSTS", raising=False)
    else:
        monkeypatch.setenv("CYBER_AGENT_ALLOWED_HOSTS", legacy_allowlist)
    # No lifespan: this HTTP middleware regression does not need a database.
    client = TestClient(create_app())
    response = client.get("/health", headers={"host": host})
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
