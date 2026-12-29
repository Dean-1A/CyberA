"""Managed Out-of-Band (OOB) callback correlation plane & live tools (P3-C3).

Provides unpredictable per-project/step canary token allocation backed by
``investigation_oob_probes``, sanitized/immutable interaction recording that
asynchronously wakes Decide via ``investigation_planning_events`` (even after
the originating Execute Step has closed), strict cross-project polling, a
lightweight runnable HTTP OOB collector ASGI app, and live-tool definitions.
"""

from __future__ import annotations

import hashlib
import inspect
import os
import re
import secrets
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field, ValidationError
from sqlalchemy import insert, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from cyber_agent.core.errors import InvalidInput, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import capability_flags, traffic
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.models import StrictModel

OOB_PROBES = t.investigation_oob_probes
ALLOWED_PROTOCOLS = frozenset({"http", "https", "dns", "smtp", "ldap"})
DEFAULT_BASE_DOMAIN = "oob.local"
MAX_INTERACTIONS_PER_PROBE = 50
MAX_RAW_REQUEST_CHARS = 4096
MAX_HEADER_VALUE_CHARS = 512

_TOKEN_RE = re.compile(r"^[0-9a-f]{16,64}$")
_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-secret",
        "x-secret-key",
    }
)
_INLINE_SECRET_RE = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|"
    r"x-auth-token|x-access-token|x-session-token|password|passwd|secret|access_token|"
    r"refresh_token|id_token)\s*[:=]\s*)(?:(?:bearer|basic|token)\s+)?([^\s;&,\r\n\"']+)",
)
_BEARER_VALUE_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}")


class AllocateOobTokenArgs(StrictModel):
    protocol: Literal["http", "https", "dns", "smtp", "ldap"] = Field(
        default="http",
        description="OOB callback protocol to expect (http, https, dns, smtp, ldap).",
    )
    note: str | None = Field(
        default=None,
        max_length=512,
        description="Optional short note describing the blind sink being probed.",
    )


class PollOobInteractionsArgs(StrictModel):
    probe_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Optional specific probe_id returned by allocate_oob_token.",
    )
    token: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Optional specific canary token returned by allocate_oob_token.",
    )


OOB_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "allocate_oob_token",
        "description": (
            "Allocate a unique, cryptographically unpredictable managed OOB canary token "
            "and callback URL/domain bound to this project and step for verifying blind "
            "vulnerabilities (Blind SSRF, Blind XXE, Blind RCE, Async SSTI, Blind XSS)."
        ),
        "input_schema": AllocateOobTokenArgs.model_json_schema(),
    },
    {
        "name": "poll_oob_interactions",
        "description": (
            "Poll recorded, immutable OOB callback interactions scoped strictly to this "
            "project (optionally filtered by probe_id or token)."
        ),
        "input_schema": PollOobInteractionsArgs.model_json_schema(),
    },
]


def _iso(value: datetime | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def _redact_text(text: str) -> str:
    if not text:
        return ""
    masked = _INLINE_SECRET_RE.sub(
        lambda m: f"{m.group(1)}{traffic.REDACTED_HEADER_VALUE}",
        text,
    )
    return _BEARER_VALUE_RE.sub(
        lambda m: f"{m.group(1)} {traffic.REDACTED_HEADER_VALUE}",
        masked,
    )


def sanitize_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    """Redact any credential-bearing HTTP headers before persistence."""
    if not headers:
        return {}
    sanitized: dict[str, str] = {}
    for raw_name, raw_val in headers.items():
        name = str(raw_name).strip()
        if not name:
            continue
        lowered = name.lower()
        val_str = str(raw_val).strip()[:MAX_HEADER_VALUE_CHARS]
        if lowered in _SENSITIVE_HEADER_NAMES or any(
            marker in lowered for marker in ("token", "secret", "password", "passwd", "cookie", "auth")
        ):
            if lowered in {"authorization", "proxy-authorization"}:
                scheme, has_space, _ = val_str.partition(" ")
                sanitized[name] = (
                    f"{scheme} {traffic.REDACTED_HEADER_VALUE}"
                    if has_space and scheme
                    else traffic.REDACTED_HEADER_VALUE
                )
            elif lowered == "cookie":
                parts = []
                for item in val_str.split(";"):
                    stripped = item.strip()
                    if not stripped:
                        continue
                    cname, sep, _ = stripped.partition("=")
                    parts.append(
                        f"{cname.strip()}={traffic.REDACTED_HEADER_VALUE}"
                        if sep
                        else traffic.REDACTED_HEADER_VALUE
                    )
                sanitized[name] = "; ".join(parts) if parts else traffic.REDACTED_HEADER_VALUE
            else:
                sanitized[name] = traffic.REDACTED_HEADER_VALUE
        else:
            sanitized[name] = _redact_text(val_str)
    return sanitized


def sanitize_raw_request(raw_request: str | None) -> str:
    """Redact credential headers and inline secrets in a captured OOB request."""
    if not raw_request:
        return ""
    bounded = str(raw_request)[:MAX_RAW_REQUEST_CHARS]
    sep = "\r\n\r\n" if "\r\n\r\n" in bounded else "\n\n"
    if sep in bounded:
        head, body = bounded.split(sep, 1)
        return f"{traffic.redact_head(head)}{sep}{_redact_text(body)}"
    return _redact_text(traffic.redact_head(bounded))


def _sanitize_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    clean: dict[str, Any] = {}
    for raw_key, value in metadata.items():
        key = str(raw_key).strip()
        if not key:
            continue
        lowered = key.lower()
        if any(
            marker in lowered
            for marker in ("authorization", "cookie", "token", "secret", "password", "passwd", "credential")
        ):
            clean[key] = traffic.REDACTED_HEADER_VALUE
        elif isinstance(value, str):
            clean[key] = _redact_text(value[:MAX_HEADER_VALUE_CHARS])
        elif isinstance(value, Mapping):
            clean[key] = _sanitize_metadata(value)
        elif isinstance(value, (int, float, bool)) or value is None:
            clean[key] = value
        else:
            clean[key] = _redact_text(str(value)[:MAX_HEADER_VALUE_CHARS])
    return clean


def _resolve_base_domain(base_domain: str | None) -> str:
    candidate = (
        base_domain
        if base_domain is not None
        else os.getenv("CYBER_AGENT_OOB_BASE_DOMAIN", DEFAULT_BASE_DOMAIN)
    )
    cleaned = candidate.strip().strip(".").lower()
    if not cleaned:
        return DEFAULT_BASE_DOMAIN
    return cleaned


def _build_callback_targets(
    token: str,
    protocol: str,
    base_domain: str,
    *,
    collector_url: str | None = None,
) -> tuple[str, str]:
    callback_domain = f"{token}.{base_domain}"
    base_url = (
        collector_url
        if collector_url is not None
        else os.getenv("CYBER_AGENT_OOB_COLLECTOR_URL", "")
    ).strip()
    if base_url:
        callback_url = f"{base_url.rstrip('/')}/{token}"
    else:
        scheme = "https" if protocol == "https" else "http"
        callback_url = f"{scheme}://{callback_domain}/{token}"
    return callback_domain, callback_url


def allocate_oob_token(
    conn,
    project_id: str,
    *,
    step_id: str | None = None,
    run_id: str | None = None,
    protocol: str = "http",
    note: str | None = None,
    base_domain: str | None = None,
) -> dict[str, Any]:
    """Allocate a cryptographically unpredictable OOB canary token bound to project/step."""
    if not project_id or not str(project_id).strip():
        raise InvalidInput("project_id must be a non-empty string")
    norm_protocol = str(protocol or "http").strip().lower()
    if norm_protocol not in ALLOWED_PROTOCOLS:
        raise InvalidInput(
            f"unsupported OOB protocol {protocol!r}; expected one of {sorted(ALLOWED_PROTOCOLS)}"
        )
    if note is not None and len(note) > 512:
        raise InvalidInput("note must be at most 512 characters")

    token = secrets.token_hex(12)
    probe_id = f"oob_{secrets.token_hex(8)}"
    created_at = utc_now()
    resolved_domain = _resolve_base_domain(base_domain)
    callback_domain, callback_url = _build_callback_targets(
        token, norm_protocol, resolved_domain
    )

    conn.execute(
        insert(OOB_PROBES).values(
            id=probe_id,
            project_id=project_id,
            step_id=step_id,
            run_id=run_id,
            token=token,
            protocol=norm_protocol,
            note=note.strip() if isinstance(note, str) and note.strip() else None,
            callback_count=0,
            first_callback_at=None,
            last_callback_at=None,
            interactions_json=[],
            created_at=created_at,
        )
    )
    return {
        "probe_id": probe_id,
        "project_id": project_id,
        "step_id": step_id,
        "run_id": run_id,
        "token": token,
        "protocol": norm_protocol,
        "callback_domain": callback_domain,
        "callback_url": callback_url,
        "note": note.strip() if isinstance(note, str) and note.strip() else None,
        "created_at": created_at.isoformat(),
    }


def record_oob_interaction(
    conn,
    token: str,
    *,
    protocol: str = "http",
    remote_addr: str = "",
    raw_request: str = "",
    headers: Mapping[str, Any] | None = None,
    metadata: Mapping[str, Any] | None = None,
    received_at: datetime | None = None,
) -> dict[str, Any] | None:
    """Record an immutable, redacted OOB callback and wake Decide asynchronously."""
    norm_token = str(token or "").strip().lower()
    if not norm_token or not norm_token.isascii():
        return None

    probe_ref = (
        conn.execute(
            select(OOB_PROBES.c.pk_id, OOB_PROBES.c.project_id).where(
                OOB_PROBES.c.token == norm_token
            )
        )
        .mappings()
        .one_or_none()
    )
    if probe_ref is None:
        return None

    project_id = probe_ref["project_id"]

    # Acquire the shared Project row lock first to maintain canonical lock order
    # (projects -> investigation_oob_probes -> investigation_projects) and prevent
    # lock-order inversion with advance_frontier and other project mutations.
    has_aggregate = False
    try:
        repo.scope(conn, project_id, lock=True)
        has_aggregate = True
    except (LookupError, ValueError, OperationalError, ProgrammingError):
        try:
            has_aggregate = (
                conn.execute(
                    select(t.investigation_projects.c.project_id).where(
                        t.investigation_projects.c.project_id == project_id
                    )
                ).first()
                is not None
            )
        except (OperationalError, ProgrammingError):
            has_aggregate = False

    # Lock the probe row before reading callback_count and interactions_json so
    # concurrent callbacks never overwrite each other.
    row = (
        conn.execute(
            select(OOB_PROBES)
            .where(OOB_PROBES.c.pk_id == probe_ref["pk_id"])
            .with_for_update()
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        return None

    ts = received_at or utc_now()
    ts_iso = ts.isoformat()
    norm_protocol = str(protocol or row["protocol"] or "http").strip().lower()[:16]
    sanitized_headers = sanitize_headers(headers)
    sanitized_raw = sanitize_raw_request(raw_request)
    sanitized_meta = _sanitize_metadata(metadata)
    clean_remote = str(remote_addr or "").strip()[:128]

    proof_material = "|".join(
        [
            str(row["project_id"]),
            str(row["id"]),
            norm_token,
            ts_iso,
            norm_protocol,
            clean_remote,
            sanitized_raw,
        ]
    )
    interaction = {
        "interaction_id": f"int_{secrets.token_hex(6)}",
        "received_at": ts_iso,
        "protocol": norm_protocol,
        "remote_addr": clean_remote,
        "headers": sanitized_headers,
        "raw_request": sanitized_raw,
        "metadata": sanitized_meta,
        "proof_sha256": hashlib.sha256(proof_material.encode("utf-8")).hexdigest(),
    }

    existing_interactions = list(row["interactions_json"] or [])
    if len(existing_interactions) < MAX_INTERACTIONS_PER_PROBE:
        updated_interactions = [*existing_interactions, interaction]
    else:
        updated_interactions = existing_interactions

    new_count = int(row["callback_count"] or 0) + 1
    first_at = row["first_callback_at"] or ts

    conn.execute(
        update(OOB_PROBES)
        .where(OOB_PROBES.c.pk_id == row["pk_id"])
        .values(
            callback_count=new_count,
            first_callback_at=first_at,
            last_callback_at=ts,
            interactions_json=updated_interactions,
        )
    )

    probe_id = row["id"]
    planning_event_emitted = False
    if has_aggregate:
        repo.advance_frontier(
            conn,
            project_id,
            delay=0,
            source_kind="oob_callback",
            source_id=probe_id,
        )
        planning_event_emitted = True

    return {
        "recorded": True,
        "probe_id": probe_id,
        "project_id": project_id,
        "step_id": row["step_id"],
        "run_id": row["run_id"],
        "token": norm_token,
        "callback_count": new_count,
        "first_callback_at": _iso(first_at),
        "last_callback_at": ts_iso,
        "interaction": interaction,
        "planning_event_emitted": planning_event_emitted,
    }


def poll_oob_interactions(
    conn,
    project_id: str,
    *,
    probe_id: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Return first-class OOB evidence items strictly scoped to ``project_id``."""
    if not project_id or not str(project_id).strip():
        raise InvalidInput("project_id must be a non-empty string")

    empty_result = {
        "project_id": project_id,
        "probes": [],
        "total_probes": 0,
        "total_callbacks": 0,
    }
    clean_project_id = str(project_id).strip()
    if not clean_project_id.isascii():
        return empty_result

    query = select(OOB_PROBES).where(OOB_PROBES.c.project_id == clean_project_id)
    if probe_id is not None:
        clean_probe_id = str(probe_id).strip()
        if not clean_probe_id or not clean_probe_id.isascii():
            return empty_result
        query = query.where(OOB_PROBES.c.id == clean_probe_id)
    if token is not None:
        clean_token = str(token).strip().lower()
        if not clean_token or not clean_token.isascii():
            return empty_result
        query = query.where(OOB_PROBES.c.token == clean_token)

    rows = conn.execute(query.order_by(OOB_PROBES.c.pk_id.asc())).mappings().all()
    probes: list[dict[str, Any]] = []
    for row in rows:
        count = int(row["callback_count"] or 0)
        probes.append(
            {
                "probe_id": row["id"],
                "project_id": row["project_id"],
                "step_id": row["step_id"],
                "run_id": row["run_id"],
                "token": row["token"],
                "protocol": row["protocol"],
                "note": row["note"],
                "callback_count": count,
                "verified": count >= 1,
                "first_callback_at": _iso(row["first_callback_at"]),
                "last_callback_at": _iso(row["last_callback_at"]),
                "interactions": list(row["interactions_json"] or []),
                "created_at": _iso(row["created_at"]),
            }
        )
    return {
        "project_id": project_id,
        "probes": probes,
        "total_probes": len(probes),
        "total_callbacks": sum(item["callback_count"] for item in probes),
    }


def extract_oob_token(
    path: str = "",
    *,
    host: str = "",
    query_params: Mapping[str, str] | None = None,
) -> str | None:
    """Extract an OOB canary token from URL path `/<token>`, Host `<token>.*`, or query."""
    for segment in (path or "").split("/"):
        cleaned = segment.strip().lower()
        if cleaned and _TOKEN_RE.fullmatch(cleaned):
            return cleaned

    host_only = (host or "").split(":", 1)[0].strip().lower()
    if host_only and "." in host_only:
        first_label = host_only.split(".", 1)[0]
        if _TOKEN_RE.fullmatch(first_label):
            return first_label

    if query_params:
        for key in ("token", "canary", "oob"):
            candidate = str(query_params.get(key) or "").strip().lower()
            if candidate and _TOKEN_RE.fullmatch(candidate):
                return candidate
    return None


CallbackHandler = Callable[..., dict[str, Any] | None | Awaitable[dict[str, Any] | None]]


def create_oob_collector_app(on_callback: CallbackHandler) -> Starlette:
    """Create a lightweight ASGI HTTP OOB callback collector.

    Captures callbacks addressed via `/<token>` or Host `<token>.<domain>`,
    redacts sensitive headers/body material, and invokes ``on_callback`` with
    structured interaction details suitable for ``record_oob_interaction``.
    """

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "oob-collector"})

    async def capture(request: Request) -> JSONResponse:
        host = request.headers.get("host", "")
        token = extract_oob_token(
            request.url.path,
            host=host,
            query_params=request.query_params,
        )
        if not token:
            return JSONResponse({"ok": True, "matched": False}, status_code=200)

        body_bytes = await request.body()
        body_preview = body_bytes[:MAX_RAW_REQUEST_CHARS].decode("utf-8", errors="replace")
        raw_headers = dict(request.headers.items())
        header_lines = "\n".join(f"{k}: {v}" for k, v in raw_headers.items())
        query_suffix = f"?{request.url.query}" if request.url.query else ""
        raw_request = (
            f"{request.method} {request.url.path}{query_suffix} HTTP/1.1\n"
            f"{header_lines}\n\n{body_preview}"
        )
        remote_addr = request.client.host if request.client else ""
        protocol = "https" if request.url.scheme == "https" else "http"
        metadata = {
            "method": request.method,
            "path": request.url.path,
            "host": host,
            "query": request.url.query,
        }

        result = on_callback(
            token,
            protocol=protocol,
            remote_addr=remote_addr,
            raw_request=sanitize_raw_request(raw_request),
            headers=sanitize_headers(raw_headers),
            metadata=_sanitize_metadata(metadata),
        )
        if inspect.isawaitable(result):
            result = await result

        return JSONResponse({"ok": True, "matched": bool(result)}, status_code=200)

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    return Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/healthz", health, methods=["GET"]),
            Route("/", capture, methods=methods),
            Route("/{path:path}", capture, methods=methods),
        ]
    )


def handle_oob_tool(
    conn,
    project_id: str,
    tool_name: str,
    arguments: Mapping[str, Any] | None,
    *,
    step_id: str | None = None,
    run_id: str | None = None,
    base_domain: str | None = None,
    flags: Mapping[str, bool | str] | None = None,
) -> dict[str, Any] | None:
    """Dispatch OOB live-tool calls (`allocate_oob_token`, `poll_oob_interactions`)."""
    if tool_name not in {"allocate_oob_token", "poll_oob_interactions"}:
        return None
    if flags is not None and not capability_flags.is_enabled(dict(flags), "oob_callbacks"):
        raise StateConflict("oob_callbacks capability is disabled for this project")

    raw_args = dict(arguments or {})
    try:
        if tool_name == "allocate_oob_token":
            parsed = AllocateOobTokenArgs.model_validate(raw_args)
            return allocate_oob_token(
                conn,
                project_id,
                step_id=step_id,
                run_id=run_id,
                protocol=parsed.protocol,
                note=parsed.note,
                base_domain=base_domain,
            )
        parsed_poll = PollOobInteractionsArgs.model_validate(raw_args)
        return poll_oob_interactions(
            conn,
            project_id,
            probe_id=parsed_poll.probe_id,
            token=parsed_poll.token,
        )
    except ValidationError as exc:
        raise InvalidInput(f"invalid arguments for {tool_name}: {exc}") from exc


def _run_standalone_collector() -> None:
    import argparse

    import uvicorn

    from cyber_agent.persistence.database import Database

    parser = argparse.ArgumentParser(description="Managed OOB HTTP callback collector")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=18090)
    args = parser.parse_args()

    db = Database(
        os.environ["CYBER_AGENT_DATABASE_URL"],
        namespace=os.getenv("CYBER_AGENT_NAMESPACE", "default"),
    )

    def _on_callback(token: str, **kwargs: Any) -> dict[str, Any] | None:
        with db.transaction() as conn:
            return record_oob_interaction(conn, token, **kwargs)

    app = create_oob_collector_app(_on_callback)
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        db.dispose()


if __name__ == "__main__":
    _run_standalone_collector()
