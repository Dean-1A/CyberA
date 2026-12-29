import json
import threading
from types import SimpleNamespace

import anyio
import httpx
import pytest
from fastapi.testclient import TestClient

from agent_dispatcher.api import create_app
from agent_dispatcher.llm import streaming
from agent_dispatcher.llm.generation import GenerateRequest
from tests.fixtures.llm_pool import SECRET_A, service_for
from tests.fixtures.llm_pool import pool_db as pool_db
from tests.unit.llm.test_registry_api import CLIENT

BODY = {"model_id": "model-b", "system_prompt": "report", "user_message": "generate"}


def sse(event):
    return ("data: " + json.dumps(event) + "\n\n").encode()


def delta(text):
    return {"type": "response.output_text.delta", "delta": text}


COMPLETE = {"type": "response.completed", "response": {"status": "completed"}}


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.closed = False

    async def __aiter__(self):
        for chunk in self.chunks:
            await anyio.lowlevel.checkpoint()
            yield chunk

    async def aclose(self):
        await anyio.lowlevel.checkpoint()
        self.closed = True


@pytest.mark.parametrize(
    "api,first,reasoning,last",
    [
        (
            "openai-responses",
            delta("report"),
            {"type": "response.reasoning_text.delta", "delta": "PRIVATE"},
            [COMPLETE],
        ),
        (
            "openai-completions",
            {"choices": [{"delta": {"content": "report"}}]},
            {"choices": [{"delta": {"reasoning_content": "PRIVATE"}}]},
            [{"choices": [{"delta": {}, "finish_reason": "stop"}]}],
        ),
        (
            "anthropic-messages",
            {
                "type": "content_block_delta",
                "delta": {"type": "text_delta", "text": "report"},
            },
            {
                "type": "content_block_delta",
                "delta": {"type": "thinking_delta", "thinking": "PRIVATE"},
            },
            [
                {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
                {"type": "message_stop"},
            ],
        ),
    ],
)
def test_native_parser_is_incremental(api, first, reasoning, last):
    async def run():
        allow_completion = anyio.Event()

        class Gated(Chunks):
            async def __aiter__(self):
                # Split even the SSE prefix / UTF-8 byte transport, not just events.
                raw = sse(reasoning) + sse(first)
                for byte in raw:
                    yield bytes([byte])
                await allow_completion.wait()
                for event in last:
                    yield sse(event)

        response = httpx.Response(200, stream=Gated([]))
        iterator = streaming.text_deltas(response, api)
        with anyio.fail_after(2):
            assert await anext(iterator) == "report"
        allow_completion.set()
        assert [part async for part in iterator] == []

    anyio.run(run)


@pytest.mark.parametrize(
    "events",
    [
        [delta("partial")],
        [delta("partial"), {"type": "response.incomplete"}],
        [
            delta("partial"),
            {"type": "response.completed", "response": {"status": "incomplete"}},
        ],
    ],
)
def test_parser_rejects_truncation(events):
    async def run():
        iterator = streaming.text_deltas(
            httpx.Response(200, stream=Chunks([sse(e) for e in events])),
            "openai-responses",
        )
        assert await anext(iterator) == "partial"
        with pytest.raises(ValueError):
            await anext(iterator)

    anyio.run(run)


@pytest.mark.parametrize("secret", [SECRET_A, 'key-"quoted"-密钥', "abcdef"])
def test_redaction_all_split_points(secret):
    patterns = {
        secret,
        json.dumps(secret)[1:-1],
        json.dumps(secret, ensure_ascii=False)[1:-1],
    }
    for pattern in patterns:
        for split in range(1, len(pattern)):
            redactor = streaming.StreamingRedactor(patterns)
            parts = [
                redactor.feed("before " + pattern[:split]),
                redactor.feed(pattern[split:] + " after"),
                redactor.feed("", final=True),
            ]
            assert "".join(parts) == "before [REDACTED] after"


def install_transport(monkeypatch, chunks, handler_check=None):
    stream = Chunks(chunks)

    def handler(request):
        assert json.loads(request.content)["stream"] is True
        if handler_check:
            handler_check(request)
        return httpx.Response(200, stream=stream)

    monkeypatch.setattr(
        streaming,
        "async_http_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    return stream


def test_stream_route_redacts_and_releases(pool_db, config, monkeypatch):
    service_for(pool_db, config)
    stream = install_transport(
        monkeypatch,
        [
            sse(delta("# Report " + SECRET_A[:8])),
            sse(delta(SECRET_A[8:])),
            sse(COMPLETE),
        ],
    )
    with TestClient(create_app(config, database=pool_db)) as client:
        response = client.post("/v1/llm/generate/stream", headers=CLIENT, json=BODY)
        assert response.headers["content-type"].startswith("application/x-ndjson")
        events = [json.loads(line) for line in response.text.splitlines()]
        assert events[:2] == [
            {"type": "status", "stage": "connecting"},
            {"type": "status", "stage": "waiting"},
        ]
        assert events[-1] == {"type": "done", "model_id": "model-b"}
        assert (
            "".join(e["text"] for e in events if e["type"] == "delta")
            == "# Report [REDACTED]"
        )
        assert stream.closed
    from sqlalchemy import select

    from agent_dispatcher.persistence.tables import llm_key_leases

    with pool_db.connection() as conn:
        assert set(conn.execute(select(llm_key_leases.c.state)).scalars()) == {
            "released"
        }


@pytest.mark.parametrize("tail", [b"", b"data: {bad}\n\n", b'data: {"type":'])
def test_stream_partial_then_safe_error(pool_db, config, monkeypatch, tail):
    service_for(pool_db, config)
    install_transport(monkeypatch, [sse(delta("partial\n")), tail])
    with TestClient(create_app(config, database=pool_db)) as client:
        events = [
            json.loads(line)
            for line in client.post(
                "/v1/llm/generate/stream", headers=CLIENT, json=BODY
            ).text.splitlines()
        ]
    assert {"type": "delta", "text": "partial\n"} in events
    assert events[-1]["type"] == "error" and events[-1]["status_code"] == 502
    assert not any(e["type"] == "done" for e in events)


def test_stream_auth_model_namespace(pool_db, config):
    service_for(pool_db, config)
    config.clients["cyber-agent"].llm_models = ["model-c"]
    with TestClient(create_app(config, database=pool_db)) as client:
        assert client.post("/v1/llm/generate/stream", json=BODY).status_code == 401
        events = client.post("/v1/llm/generate/stream", headers=CLIENT, json=BODY).text
        assert json.loads(events)["status_code"] == 403
    other = config.model_copy(deep=True, update={"namespace": "other"})
    with TestClient(create_app(other, database=pool_db)) as client:
        assert (
            client.post(
                "/v1/llm/generate/stream", headers=CLIENT, json=BODY
            ).status_code
            == 409
        )


def fake_reservation(monkeypatch, reserve=None, release=None):
    result = (
        {"api": "openai-responses", "max_tokens": 100},
        (
            "lease",
            {"upstream_model": "upstream", "base_url": "https://gateway.test"},
            SECRET_A,
        ),
    )
    monkeypatch.setattr(streaming, "reserve_generation", reserve or (lambda *a: result))
    return SimpleNamespace(
        redaction_patterns=lambda: {SECRET_A}, release_direct=release
    ), result


def test_disconnect_while_suspended_at_yield_closes_before_release(monkeypatch):
    stream = install_transport(monkeypatch, [sse(delta("partial")), sse(COMPLETE)])
    released = []

    def release(identity):
        assert stream.closed
        released.append(identity)

    pool, _ = fake_reservation(monkeypatch, release=release)

    async def run():
        response = streaming.generate_stream(pool, "client", GenerateRequest(**BODY))

        async def send(message):
            if message.get("body", b"").find(b'"delta"') >= 0:
                raise OSError("disconnected")

        async def receive():
            await anyio.sleep_forever()

        from starlette.requests import ClientDisconnect

        with pytest.raises(ClientDisconnect):
            await response(
                {"type": "http", "asgi": {"spec_version": "2.4"}}, receive, send
            )
        assert released == ["lease"]

    anyio.run(run)


def test_cancel_during_reservation_does_not_lose_lease(monkeypatch):
    entered = threading.Event()
    finish = threading.Event()
    released = []
    pool, result = fake_reservation(monkeypatch, release=released.append)

    def reserve(*args):
        entered.set()
        assert finish.wait(5)
        return result

    monkeypatch.setattr(streaming, "reserve_generation", reserve)

    async def run():
        async def consume():
            async for _ in streaming.generate_events(
                pool, "client", GenerateRequest(**BODY)
            ):
                pass

        async with anyio.create_task_group() as group:
            group.start_soon(consume)
            await anyio.to_thread.run_sync(entered.wait)
            group.cancel_scope.cancel()
            finish.set()
        assert released == ["lease"]

    anyio.run(run)


@pytest.mark.parametrize(
    "api,event",
    [
        ("openai-completions", {"choices": [{"delta": {}, "finish_reason": "length"}]}),
        (
            "anthropic-messages",
            {"type": "message_delta", "delta": {"stop_reason": "max_tokens"}},
        ),
    ],
)
def test_other_provider_truncation(api, event):
    async def run():
        response = httpx.Response(200, stream=Chunks([sse(event)]))
        with pytest.raises(ValueError):
            await anext(streaming.text_deltas(response, api))

    anyio.run(run)


def test_cancel_during_upstream_read_closes_before_release(monkeypatch):
    released = []

    async def run():
        entered = anyio.Event()

        class Blocked(Chunks):
            async def __aiter__(self):
                yield sse(delta("partial"))
                entered.set()
                await anyio.sleep_forever()

        stream = Blocked([])

        def release(identity):
            assert stream.closed
            released.append(identity)

        pool, _ = fake_reservation(monkeypatch, release=release)
        monkeypatch.setattr(
            streaming,
            "async_http_client",
            lambda: httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(200, stream=stream)
                )
            ),
        )

        async def consume():
            async for _ in streaming.generate_events(
                pool, "client", GenerateRequest(**BODY)
            ):
                pass

        async with anyio.create_task_group() as group:
            group.start_soon(consume)
            await entered.wait()
            group.cancel_scope.cancel()
        assert released == ["lease"]

    anyio.run(run)
