import json
import socket
import struct
from threading import Thread
from types import SimpleNamespace

import pytest

from agent_dispatcher.runtimes.docker.browser import CLIENT, MAX_REQUEST, request


class Stream:
    def __init__(self, sock):
        self._sock = sock

    def close(self):
        self._sock.close()


def test_private_stdin_roundtrip_demultiplexes_stdout():
    local, remote = socket.socketpair()
    captured = {}
    payload = {
        "operation": "human",
        "arguments": {"action": "type", "text": "invented-password"},
    }
    response = {"ok": True, "result": {"image": "fixture-image"}}

    def server():
        with remote:
            incoming = bytearray()
            while chunk := remote.recv(4096):
                incoming.extend(chunk)
            captured["stdin"] = json.loads(incoming)
            for channel, data in [
                (2, b"diagnostic ignored"),
                (1, json.dumps(response).encode()),
            ]:
                remote.sendall(struct.pack(">BxxxI", channel, len(data)) + data)

    def create(container_id, command, **options):
        assert command == ["node", CLIENT]
        assert options["stdin"] and not options["tty"]
        assert "invented-password" not in str((command, options))
        return {"Id": "fixture-exec"}

    api = SimpleNamespace(
        exec_create=create, exec_start=lambda *_args, **_kwargs: Stream(local)
    )
    container = SimpleNamespace(id="fixture", client=SimpleNamespace(api=api))
    thread = Thread(target=server)
    thread.start()
    try:
        assert request(container, payload, timeout=2) == response
    finally:
        local.close()
        thread.join(2)
    assert not thread.is_alive()
    assert captured["stdin"] == payload


def test_oversized_input_rejected_before_exec():
    with pytest.raises(ValueError, match="size limit"):
        request(None, {"text": "x" * MAX_REQUEST})


def test_incomplete_reply_is_not_replayed():
    local, remote = socket.socketpair()
    calls = []

    def server():
        with remote:
            while remote.recv(4096):
                pass
            remote.sendall(struct.pack(">BxxxI", 1, 40) + b"incomplete")

    def create(*args, **kwargs):
        calls.append(args)
        return {"Id": "fixture-exec"}

    api = SimpleNamespace(
        exec_create=create, exec_start=lambda *_args, **_kwargs: Stream(local)
    )
    thread = Thread(target=server)
    thread.start()
    try:
        with pytest.raises(ConnectionError, match="outcome is unknown"):
            request(
                SimpleNamespace(id="fixture", client=SimpleNamespace(api=api)),
                {"operation": "call"},
                timeout=2,
            )
    finally:
        local.close()
        thread.join(2)
    assert len(calls) == 1
