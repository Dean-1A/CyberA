"""Bound HTTP input before JSON parsing; handle chunked bodies as well as length headers."""

import errno
import tempfile
from tempfile import SpooledTemporaryFile

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from cyber_agent.api.errors import domain_status
from cyber_agent.core.errors import DomainError
from cyber_agent.scenarios.investigation.dast import materials


class BodyLimitMiddleware:
    def __init__(self, app, max_bytes=8 * 1024 * 1024):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope.get("path") == "/api/projects/dast" and scope.get("method") == "POST":
            return await self._upload(scope, receive, send)
        headers = dict(scope.get("headers", []))
        try:
            length = int(headers.get(b"content-length", b"0"))
        except ValueError:
            length = self.max_bytes + 1
        if length < 0 or length > self.max_bytes:
            return await self._reject(scope, receive, send)
        messages = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            size += len(message.get("body", b""))
            if size > self.max_bytes:
                return await self._reject(scope, receive, send)
            messages.append(message)
            if not message.get("more_body", False):
                break
        iterator = iter(messages)

        async def replay():
            try:
                return next(iterator)
            except StopIteration:
                return await receive()

        await self.app(scope, replay, send)

    async def _upload(self, scope, receive, send):
        # Spool before multipart parsing; bound both declared and chunked bodies.
        limit = materials.MAX_BODY_BYTES
        try:
            length = int(dict(scope.get("headers", [])).get(b"content-length", b"0"))
        except ValueError:
            length = -1
        if length < 0 or length > limit:
            return await self._reject(scope, receive, send)
        try:
            # Only budget this request, not the configured 20 GiB maximum.
            materials.ensure_disk_space(tempfile.gettempdir(), 2 * length)
            return await self._spool_upload(scope, receive, send, limit)
        except DomainError as exc:
            await JSONResponse({"detail": str(exc)}, status_code=domain_status(exc))(
                scope, receive, send
            )
        except OSError as exc:
            if exc.errno not in {errno.ENOSPC, errno.EDQUOT}:
                raise
            await JSONResponse(
                {"detail": "Insufficient disk space for material upload"},
                status_code=507,
            )(scope, receive, send)

    async def _spool_upload(self, scope, receive, send, limit):
        with SpooledTemporaryFile(max_size=1024 * 1024) as body:
            size = 0
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                size += len(chunk)
                if size > limit:
                    return await self._reject(scope, receive, send)
                await run_in_threadpool(body.write, chunk)
                if not message.get("more_body", False):
                    break
            # The original spool already occupies disk; multipart parsing needs
            # at most one additional copy of the actual received body.
            materials.ensure_disk_space(tempfile.gettempdir(), size)
            body.seek(0)
            remaining = size

            async def replay():
                nonlocal remaining
                if remaining < 0:
                    return await receive()
                chunk = await run_in_threadpool(body.read, 64 * 1024)
                remaining -= len(chunk)
                more = remaining > 0
                if not more:
                    remaining = -1
                    body.close()  # No middleware spool overlaps normalization/staging.
                return {"type": "http.request", "body": chunk, "more_body": more}

            await self.app(scope, replay, send)

    @staticmethod
    async def _reject(scope, receive, send):
        response = JSONResponse(
            {
                "error": {
                    "code": "request_too_large",
                    "message": "request body exceeds the Server limit",
                }
            },
            status_code=413,
        )
        await response(scope, receive, send)
