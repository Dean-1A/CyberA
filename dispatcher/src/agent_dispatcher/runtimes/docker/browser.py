"""Bounded private IPC; browser commands travel over stdin, never argv or files."""

import json
import socket
import struct
import time

MAX_REQUEST = 256 * 1024
MAX_RESPONSE = 4 * 1024 * 1024
CLIENT = "/opt/cyberagent-browser/browser-service-client.mjs"


def request(container, command: dict, *, timeout: float = 65) -> dict:
    payload = json.dumps(command, ensure_ascii=False).encode() + b"\n"
    if len(payload) > MAX_REQUEST:
        raise ValueError("browser request exceeds its size limit")
    api = container.client.api
    execution = api.exec_create(
        container.id, ["node", CLIENT], stdin=True, stdout=True, stderr=True, tty=False
    )
    stream = api.exec_start(execution["Id"], socket=True, tty=False)
    sock = getattr(stream, "_sock", stream)
    deadline = time.monotonic() + timeout
    output = bytearray()
    total = 0

    def read_exact(size, *, eof=False):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    "browser response timed out; action outcome is unknown"
                )
            sock.settimeout(remaining)
            part = sock.recv(size - len(data))
            if not part:
                if eof and not data:
                    return None
                raise ConnectionError(
                    "browser response was interrupted; action outcome is unknown"
                )
            data.extend(part)
        return bytes(data)

    try:
        sock.settimeout(timeout)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        while header := read_exact(8, eof=True):
            channel, size = struct.unpack(">BxxxI", header)
            total += size
            if channel not in {1, 2} or total > MAX_RESPONSE:
                raise ValueError("invalid or oversized browser response")
            data = read_exact(size)
            if channel == 1:
                output.extend(data)
        value = json.loads(output)
        if not isinstance(value, dict) or not isinstance(value.get("ok"), bool):
            raise ValueError("invalid browser response envelope")
        return value
    finally:
        # docker-py retains the owning HTTP response on SocketIO. Close it first
        # so Python's HTTP finalizer does not flush an already-closed raw stream.
        response = getattr(stream, "_response", None)
        if response is not None:
            response.close()
        stream.close()
