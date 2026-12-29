"""Record every target exchange into the owning project's traffic store.

The project is found by the client's source IP (all Runs of a project execute in
one container). The Dispatcher publishes ``<traffic_dir>/_control.json``:
``{"ip_to_project": {ip: project_id}, "ignore_hosts": [host, ...]}``.
``ignore_hosts`` (LLM endpoints) become mitmproxy ``ignore_hosts`` patterns, so
those connections are tunnelled by SNI/address without decryption. Unknown
source IPs are recorded under ``_unattributed``.

Hooks only enqueue; one background thread decodes and writes in batches, so the
mitmproxy event loop never waits on SQLite or the filesystem.

Large bodies stream both ways: a request or response whose Content-Length
exceeds ``stream_body_limit``, or whose length is unknown (chunked, read to
close), is forwarded chunk by chunk instead of being held whole. A tee keeps at
most that many bytes for the recording, which then says whether it holds the
whole body or only a prefix. A streamed request sends its headers right after
the ``requestheaders`` hook, so every addon that changes request headers or
waits before sending (UA marker, host headers, identity injection, noise
governor) works there, never in ``request``. A request the gateway answers
itself is not streamed, and a flow another addon marked
``needs_whole_response`` (identity injection masks credentials in the body)
never streams its response.
"""

import asyncio
import logging
import queue
import re
import threading
import time
from pathlib import Path

import control_file
from mitmproxy import ctx, exceptions, http
from mitmproxy.net import encoding
from mitmproxy.net.http.http1.read import expected_http_body_size
from mitmproxy.utils import human
from traffic_store import (
    DEFAULT_MAX_PROJECT_BLOB_BYTES,
    UNATTRIBUTED,
    Exchange,
    StreamMessage,
    TrafficStore,
)

LOG = logging.getLogger(__name__)
QUEUE_LIMIT = 20_000
BATCH = 500
RELOAD_SECONDS = 2


def ignore_patterns(hosts):
    # mitmproxy matches "host:port" strings: the SNI/Host header and the address.
    return [rf"^{re.escape(host.lower())}:\d+$" for host in sorted(set(hosts))]


def head_lines(fields):
    return "".join(
        f"{name.decode('latin-1')}: {value.decode('latin-1')}\n" for name, value in fields
    )


class BodyTee:
    """A request or response stream callable that forwards every chunk unchanged and keeps
    the first ``limit`` bytes for the recording."""

    def __init__(self, limit: int):
        self.limit = limit
        self.kept = bytearray()
        self.total = 0

    def __call__(self, data: bytes) -> bytes:
        self.total += len(data)
        room = self.limit - len(self.kept)
        if room > 0:
            self.kept += data[:room]
        return data


def streamed_body(message: http.Message, tee: BodyTee | None):
    """(body, state, total) for a streamed request or response."""
    if tee is None:  # Streamed by something else: nothing was kept.
        return b"", "truncated", None
    raw = bytes(tee.kept)
    if tee.total > len(raw):
        return raw, "truncated", tee.total
    coding = message.headers.get("content-encoding", "")
    if coding:
        try:
            raw = encoding.decode(raw, coding)
        except ValueError:
            pass  # Keep the bytes as sent, like get_content(strict=False).
    return raw, "complete", None


def recorded_body(message: http.Message, tee: BodyTee | None):
    """(body, state, total) as recorded: whole, or the tee's prefix when streamed."""
    if message.raw_content is None and message.stream:
        return streamed_body(message, tee)
    return message.get_content(strict=False) or b"", "complete", None


def stream_size(flow: http.HTTPFlow, limit: int | None, response=None) -> bool:
    """Whether a body of this declared size should stream rather than be held."""
    if not limit:
        return False
    try:
        expected = expected_http_body_size(flow.request, response)
    except ValueError:
        return False  # Malformed length: let mitmproxy reject it as usual.
    return expected is None or expected == -1 or expected > limit


def exchange(flow: http.HTTPFlow, recorded_at: float) -> Exchange:
    request, response = flow.request, flow.response
    # Identity injection records what the Agent sent plus a marker, never the
    # injected credentials (see identity_injection.py).
    fields = list(flow.metadata.get("identity_recorded_request_fields") or request.headers.fields)
    if not any(name.lower() == b"host" for name, _ in fields):
        # HTTP/2 carries :authority instead; keep the capture replayable.
        fields.insert(0, (b"Host", (request.host_header or request.pretty_host).encode()))
    req_head = f"{request.method} {request.path} {request.http_version}\n" + head_lines(fields)
    if response is not None:
        resp_head = (
            f"{response.http_version} {response.status_code} {response.reason}\n"
            + head_lines(response.headers.fields)
        )
        resp_body, resp_state, resp_total = recorded_body(
            response, flow.metadata.get("recorded_response_tee")
        )
        resp_type = response.headers.get("content-type", "")
    else:
        resp_head = f"ERROR {flow.error.msg if flow.error else 'no response'}\n"
        resp_body, resp_type, resp_state, resp_total = b"", "", "complete", None
    ts = int(recorded_at)
    ex_id = flow.metadata.get("recorded_exchange_id") or f"{ts}-{flow.id.replace('-', '')[:8]}"
    flow.metadata["recorded_exchange_id"] = ex_id
    req_body, req_state, req_total = recorded_body(request, flow.metadata.get("recorded_request_tee"))
    return Exchange(
        id=ex_id,
        ts=ts,
        host=request.pretty_host.lower(),
        method=request.method,
        url=request.pretty_url,
        path=request.path.split("?", 1)[0],
        status=response.status_code if response is not None else 0,
        req_head=req_head,
        req_body=req_body,
        req_type=request.headers.get("content-type", ""),
        resp_head=resp_head,
        resp_body=resp_body,
        resp_type=resp_type,
        resp_state=resp_state,
        resp_total=resp_total,
        req_state=req_state,
        req_total=req_total,
    )


class TrafficRecorder:
    def __init__(self):
        self.queue = queue.Queue(maxsize=QUEUE_LIMIT)
        self.ip_to_project = {}
        self.ignore_hosts = None
        self.control = control_file.View()
        self.dropped = 0
        self.thread = None
        self.watcher = None
        self.store = None
        self.unmapped = set()
        self.stream_limit = None

    def load(self, loader):
        loader.add_option(
            "traffic_dir", str, "",
            "Root of per-project traffic stores and _control.json; empty disables recording.",
        )
        loader.add_option(
            "max_project_blob_mb", int, DEFAULT_MAX_PROJECT_BLOB_BYTES // (1024 * 1024),
            "Per-project spilled blob disk quota in MiB (0 disables pruning).",
        )
        loader.add_option(
            "stream_body_limit", str, "4m",
            "Stream request and response bodies above this size or of unknown "
            "length, recording at most this many bytes; empty disables streaming.",
        )

    def configure(self, updated):
        if "stream_body_limit" in updated:
            try:
                self.stream_limit = human.parse_size(ctx.options.stream_body_limit or None)
            except ValueError as exc:
                raise exceptions.OptionsError(f"invalid stream_body_limit: {exc}") from None
        if "traffic_dir" not in updated or not ctx.options.traffic_dir or self.thread:
            return
        quota_mb = max(0, int(getattr(ctx.options, "max_project_blob_mb", 512)))
        self.store = TrafficStore(
            ctx.options.traffic_dir, max_project_blob_bytes=quota_mb * 1024 * 1024
        )
        self.thread = threading.Thread(target=self._write_loop, name="traffic-writer", daemon=True)
        self.thread.start()
        self.reload()

    def running(self):
        if self.store and self.watcher is None:
            self.watcher = asyncio.get_running_loop().create_task(self._watch())

    async def _watch(self):
        while True:
            await asyncio.sleep(RELOAD_SECONDS)
            self.reload()

    def reload(self):
        """Apply a changed control file. Missing or invalid keeps the last mapping."""
        path = Path(ctx.options.traffic_dir) / "_control.json"
        try:
            change = self.control.refresh(path)
        except (OSError, ValueError) as exc:
            LOG.warning("ignoring invalid traffic control file %s: %s", path, exc)
            return
        if change == "missing":
            LOG.warning("traffic control file %s is missing; keeping the last mapping", path)
        if change != "loaded":
            return
        mapping, hosts = self.control.ip_to_project, self.control.ignore_hosts
        self.ip_to_project = mapping
        patterns = ignore_patterns(hosts)
        if patterns != self.ignore_hosts:
            # next_layer reads the option for every new connection.
            ctx.options.update(ignore_hosts=patterns)
            self.ignore_hosts = patterns
        LOG.info("traffic mapping: %d source IPs, %d ignored hosts", len(mapping), len(hosts))

    def _enqueue(self, flow: http.HTTPFlow):
        if self.store is None or flow.request is None:
            return
        address = flow.client_conn.peername[0] if flow.client_conn.peername else ""
        project = self.ip_to_project.get(address, UNATTRIBUTED)
        now = time.time()
        flow.metadata.setdefault(
            "recorded_exchange_id", f"{int(now)}-{flow.id.replace('-', '')[:8]}"
        )
        try:
            self.queue.put_nowait(("exchange", project, address, flow, now))
        except queue.Full:
            self.dropped += 1
            if self.dropped == 1 or self.dropped % 1000 == 0:
                LOG.error("traffic writer is behind; dropped %d exchanges", self.dropped)

    def requestheaders(self, flow: http.HTTPFlow):
        # Runs after the header addons (load order), so the headers are final.
        request = flow.request
        if flow.response is not None or request.stream:
            return  # Answered by the gateway itself, or streamed by something else.
        if not stream_size(flow, self.stream_limit):
            return
        tee = BodyTee(self.stream_limit)
        request.stream = tee
        flow.metadata["recorded_request_tee"] = tee

    def responseheaders(self, flow: http.HTTPFlow):
        response = flow.response
        if response is None or response.stream:
            return
        if flow.metadata.get("needs_whole_response"):
            return  # Another addon (identity masking) must see the whole body.
        if not stream_size(flow, self.stream_limit, response):
            return
        tee = BodyTee(self.stream_limit)
        response.stream = tee
        flow.metadata["recorded_response_tee"] = tee

    def response(self, flow: http.HTTPFlow):
        self._enqueue(flow)

    def error(self, flow: http.HTTPFlow):
        self._enqueue(flow)

    def websocket_message(self, flow: http.HTTPFlow):
        if self.store is None or flow.websocket is None or not flow.websocket.messages:
            return
        address = flow.client_conn.peername[0] if flow.client_conn.peername else ""
        project = self.ip_to_project.get(address, UNATTRIBUTED)
        msg = flow.websocket.messages[-1]
        seq = len(flow.websocket.messages) - 1
        now = int(getattr(msg, "timestamp", None) or time.time())
        ex_id = flow.metadata.get("recorded_exchange_id") or f"{now}-{flow.id.replace('-', '')[:8]}"
        flow.metadata["recorded_exchange_id"] = ex_id
        record = StreamMessage(
            exchange_id=ex_id,
            seq=seq,
            ts=now,
            direction="client" if msg.from_client else "server",
            opcode="text" if msg.is_text else "binary",
            body=bytes(msg.content or b""),
        )
        try:
            self.queue.put_nowait(("ws", project, address, record, now))
        except queue.Full:
            self.dropped += 1

    def _write_loop(self):
        while True:
            items = [self.queue.get()]
            while items[-1] is not None and len(items) < BATCH:
                try:
                    items.append(self.queue.get_nowait())
                except queue.Empty:
                    break
            stop = items[-1] is None
            exchange_groups = {}
            ws_groups = {}
            for entry in filter(None, items):
                kind, project, address, payload, recorded_at = entry
                if project == UNATTRIBUTED and address not in self.unmapped:
                    self.unmapped.add(address)
                    LOG.warning("recording traffic from unmapped source %s", address)
                if kind == "ws":
                    ws_groups.setdefault(project, []).append(payload)
                    continue
                try:
                    exchange_groups.setdefault(project, []).append(
                        exchange(payload, recorded_at)
                    )
                except Exception:  # One malformed flow must not stop recording.
                    LOG.exception("cannot record flow %s", payload.id)
            for project, exchanges in exchange_groups.items():
                try:
                    self.store.write(project, exchanges)
                except Exception:
                    LOG.exception("cannot write %d exchanges for %s", len(exchanges), project)
            for project, messages in ws_groups.items():
                try:
                    self.store.write_messages(project, messages)
                except Exception:
                    LOG.exception("cannot write %d ws frames for %s", len(messages), project)
            if stop:
                self.store.close()
                return

    def done(self):
        if self.watcher:
            self.watcher.cancel()
        if self.thread:
            self.queue.put(None)  # Flush what is queued, then stop.
            self.thread.join(timeout=30)


addons = [TrafficRecorder()]
