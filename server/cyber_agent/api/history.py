"""Shared database reads scoped to the registered project owner namespace."""

import json
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.dialects.mysql import insert

from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import reading_namespace
from cyber_agent.persistence.tables import project_read_endpoints, projects

# Sandbox endpoints expose interactive environment URLs, so are intentionally absent.
READ_VIEWS = {
    "",
    "runs",
    "timeline",
    "facts",
    "goals",
    "intents",
    "hints",
    "export",
    "approvals",
    "findings",
    "assets",  # Identity/declaration metadata only; no raw artifact downloads.
    "asset-graph",
    "coverage-ledger",  # Persisted exclusion records; same data as assets/*/observations.
    "heat",  # FGS heat projection over the persisted graph.
    "report",  # Saved AI report files; generation stays namespace-local.
    "capabilities",
    "policy",
    "outcomes",
    "review-queue",
    "primitives",
    "hypotheses",
    "passive-signals",
    "harnesses",
    "oob-probes",
    "traffic",
    "telemetry",
}

# Exact paths only: the login decision and session list are plain state, while
# everything below `login/` drives or screenshots the owner's live browser.
READ_PATHS = {"login"}

_PREFIX = b"/api/projects/"


class ReadOnlyHistory:
    """Read existing owner-local files; never forward caller credentials or bodies."""

    def __init__(self, url: str):
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ValueError(
                "Project read endpoint must be a credential-free HTTP(S) origin"
            )
        self.url = url.rstrip("/")



def register_read_endpoint(database, public_url):
    if not public_url:
        return
    origin = ReadOnlyHistory(public_url).url
    with database.transaction() as conn:
        statement = insert(project_read_endpoints).values(
            namespace=database.namespace, public_url=origin, updated_at=utc_now()
        )
        conn.execute(
            statement.on_duplicate_key_update(
                public_url=statement.inserted.public_url,
                updated_at=statement.inserted.updated_at,
            )
        )


class HistoryMiddleware:
    """Serve foreign-namespace project reads from the shared database."""

    def __init__(self, app):
        self.app = app

    @staticmethod
    def _database(scope):
        # Services and the database are bound on application startup.
        return scope["app"].state.services.database

    @staticmethod
    def _project_namespace(database, project_id):
        with database.connection() as conn:
            row = (
                conn.execute(
                    select(
                        projects.c.id,
                        projects.c.namespace,
                        project_read_endpoints.c.public_url,
                    )
                    .select_from(
                        projects.outerjoin(
                            project_read_endpoints,
                            projects.c.namespace == project_read_endpoints.c.namespace,
                        )
                    )
                    .where(projects.c.id == project_id)
                )
                .mappings()
                .first()
            )
            return dict(row) if row else None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/projects/"):
            await self.app(scope, receive, send)
            return
        remainder = scope["path"][len("/api/projects/") :]
        project_id, _, view = remainder.partition("/")
        if not project_id:
            await self.app(scope, receive, send)
            return
        from starlette.concurrency import run_in_threadpool

        owner = await run_in_threadpool(
            self._project_namespace, self._database(scope), project_id
        )
        if owner is None or owner["namespace"] == self._database(scope).namespace:
            await self.app(scope, receive, send)
            return
        if scope["method"] != "GET" or (
            view.split("/", 1)[0] not in READ_VIEWS and view not in READ_PATHS
        ):
            await self._deny(send)
            return
        if view:
            with reading_namespace(owner["namespace"]):
                await self.app(scope, receive, send)
            return
        messages = []

        async def collect(message):
            messages.append(message)

        with reading_namespace(owner["namespace"]):
            await self.app(scope, receive, collect)
        await self._send_detail(send, messages, owner)

    async def _deny(self, send):
        body = json.dumps({"detail": "history projects are read-only"}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _send_detail(self, send, messages, owner):
        status, headers = None, []
        chunks = []
        for message in messages:
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = list(message.get("headers") or [])
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
        body = b"".join(chunks)
        if status == 200:
            try:
                detail = json.loads(body)
                detail["project"]["read_only"] = True
                detail["project"]["namespace"] = owner["namespace"]
                if owner.get("public_url"):
                    detail["project"]["owner_url"] = owner["public_url"]
                body = json.dumps(detail, ensure_ascii=False).encode()
                headers = [
                    (key, value)
                    for key, value in headers
                    if key.lower() not in {b"content-length", b"content-type"}
                ]
                headers = [(b"content-type", b"application/json"), *headers]
            except (ValueError, TypeError, KeyError):
                pass
        headers = [
            (key, value) for key, value in headers if key.lower() != b"content-length"
        ]
        headers.append((b"content-length", str(len(body)).encode()))
        headers.append((b"cache-control", b"no-store"))
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": body})
