"""Read-only Server endpoints supporting remote CLI traffic and telemetry inspection."""

from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from types import SimpleNamespace
from typing import Annotated, Any
from urllib.parse import unquote, urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes.login_browser import same_origin
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import (
    policy_engine,
    runtime_telemetry,
    traffic,
)
from cyber_agent.scenarios.investigation import repository as repo

router = APIRouter(prefix="/api/projects/{project_id}", tags=["cli-ops"])
Services = Annotated[Any, Depends(services)]

_SAFE_PROJECT_ID = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$")
_EXCHANGE_ID = re.compile(traffic.EXCHANGE_ID)
_EXTRA_SECRET_HEADERS = frozenset(
    {
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-secret",
        "x-secret-key",
    }
)
_SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "token",
        "api_key",
        "apikey",
        "access_token",
        "secret",
        "password",
        "sig",
        "signature",
    }
)


def _validate_project_id(project_id: str) -> None:
    if not _SAFE_PROJECT_ID.fullmatch(project_id):
        raise HTTPException(404, "project not found")


def _exchange_columns(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("PRAGMA table_info(exchanges)").fetchall()
    return {str(row[1]).lower() for row in rows if len(row) > 1}


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _redact_url_query(url: str | None) -> str | None:
    if not url or "?" not in url:
        return url
    parts = urlsplit(url)
    if not parts.query:
        return url
    changed = False
    redacted_pairs: list[str] = []
    for pair in parts.query.split("&"):
        if not pair:
            redacted_pairs.append(pair)
            continue
        key, eq, _ = pair.partition("=")
        if eq and unquote(key).strip().lower() in _SENSITIVE_QUERY_PARAMS:
            redacted_pairs.append(f"{key}={traffic.REDACTED_HEADER_VALUE}")
            changed = True
        else:
            redacted_pairs.append(pair)
    if not changed:
        return url
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, "&".join(redacted_pairs), parts.fragment)
    )


def _redact_cli_head(head: str) -> str:
    """Redact additional sensitive headers and sensitive query params in request head."""
    if not head:
        return head
    lines = head.splitlines(keepends=True)
    if not lines:
        return head

    out: list[str] = []
    first = lines[0]
    first_ending = (
        "\r\n" if first.endswith("\r\n") else "\n" if first.endswith("\n") else ""
    )
    first_body = first[: len(first) - len(first_ending)] if first_ending else first
    first_parts = first_body.split(" ")
    if (
        len(first_parts) >= 2
        and not first_parts[0].upper().startswith("HTTP/")
        and "?" in first_parts[1]
    ):
        first_parts[1] = _redact_url_query(first_parts[1]) or first_parts[1]
        out.append(" ".join(first_parts) + first_ending)
    else:
        out.append(first)

    for line in lines[1:]:
        ending = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
        body = line[: len(line) - len(ending)] if ending else line
        name, sep, value = body.partition(":")
        if not sep:
            out.append(line)
            continue
        lowered = name.strip().lower()
        if lowered in _EXTRA_SECRET_HEADERS:
            out.append(f"{name}: {traffic.REDACTED_HEADER_VALUE}{ending}")
        elif lowered in {"referer", "location"} and "?" in value:
            redacted_val = _redact_url_query(value.strip()) or value.strip()
            out.append(f"{name}: {redacted_val}{ending}")
        else:
            out.append(line)
    return "".join(out)


@router.get("/traffic")
def search_project_traffic(
    project_id: str,
    request: Request,
    container: Services,
    response: Response,
    host: str | None = Query(None, max_length=2048),
    method: str | None = Query(None, max_length=32),
    path_contains: str | None = Query(None, max_length=2048),
    status_min: int | None = Query(None, ge=100, le=599),
    status_max: int | None = Query(None, ge=100, le=599),
    identity: str | None = Query(None, max_length=128),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.database.connection() as conn:
        get_project(conn, project_id)

    if traffic.root() is None or not _SAFE_PROJECT_ID.fullmatch(project_id):
        return {
            "available": False,
            "items": [],
            "total": 0,
            "limit": limit,
            "offset": offset,
        }

    try:
        sqlite_conn = traffic._connect(project_id)
    except sqlite3.Error:
        raise HTTPException(503, "traffic store temporarily unavailable") from None
    if sqlite_conn is None:
        return {
            "available": False,
            "items": [],
            "total": 0,
            "limit": limit,
            "offset": offset,
        }

    where: list[str] = []
    params: list[Any] = []

    if host:
        try:
            norm_host, port = traffic.normalize_host(host)
        except repo.SolvingConflict as exc:
            sqlite_conn.close()
            raise HTTPException(422, str(exc)) from None
        where.append("e.host = ?")
        params.append(norm_host)
        if port is not None:
            authority = f"[{norm_host}]" if ":" in norm_host else norm_host
            prefixes = [f"%://{authority}:{port}"]
            prefixes += {
                443: [f"https://{authority}"],
                80: [f"http://{authority}"],
            }.get(port, [])
            where.append(
                "("
                + " OR ".join(
                    ["e.url LIKE ? OR e.url LIKE ? OR e.url LIKE ?"] * len(prefixes)
                )
                + ")"
            )
            for prefix in prefixes:
                params.extend([prefix + "/%", prefix + "?%", prefix])

    if method:
        where.append("UPPER(e.method) = ?")
        params.append(method.strip().upper())

    if path_contains:
        pattern = traffic._like(path_contains)
        where.append("(e.url LIKE ? ESCAPE '\\' OR e.url_template LIKE ? ESCAPE '\\')")
        params.extend([pattern, pattern])

    if status_min is not None:
        where.append("e.status >= ?")
        params.append(status_min)

    if status_max is not None:
        where.append("e.status <= ?")
        params.append(status_max)

    try:
        with closing(sqlite_conn):
            columns = _exchange_columns(sqlite_conn)
            identity_col = (
                "identity"
                if "identity" in columns
                else "account"
                if "account" in columns
                else None
            )
            join_sql = ""
            if identity and identity.strip():
                cleaned = identity.strip().lower()
                if identity_col:
                    where.append(f"LOWER(e.{identity_col}) = ?")
                    params.append(cleaned)
                else:
                    join_sql = " JOIN exchange_bodies b ON b.id = e.id"
                    escaped = _like_escape(cleaned)
                    head_expr = (
                        "CHAR(10) || REPLACE(LOWER(b.req_head), CHAR(13), '') || CHAR(10)"
                    )
                    where.append(
                        f"({head_expr} LIKE ? ESCAPE '\\' "
                        f"OR {head_expr} LIKE ? ESCAPE '\\' "
                        f"OR {head_expr} LIKE ? ESCAPE '\\' "
                        f"OR {head_expr} LIKE ? ESCAPE '\\')"
                    )
                    params.extend(
                        [
                            f"%\nx-cyberagent-identity-injected: {escaped} %",
                            f"%\nx-cyberagent-identity-injected: {escaped}\n%",
                            f"%\nx-cyber-identity: {escaped}\n%",
                            f"%\nx-cyber-identity: {escaped} %",
                        ]
                    )

            where_sql = (" WHERE " + " AND ".join(where)) if where else ""
            total = int(
                sqlite_conn.execute(
                    f"SELECT COUNT(*) FROM exchanges e{join_sql}{where_sql}",
                    params,
                ).fetchone()[0]
            )
            extra_col = f", e.{identity_col}" if identity_col else ""
            rows = sqlite_conn.execute(
                "SELECT e.id, e.ts, e.host, e.method, e.url, e.status, "
                f"e.content_type, e.req_len, e.resp_len{extra_col} "
                f"FROM exchanges e{join_sql}{where_sql} "
                "ORDER BY e.ts DESC, e.id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
    except sqlite3.Error:
        raise HTTPException(503, "traffic store temporarily unavailable") from None

    items = []
    for row in rows:
        item = {
            "id": row[0],
            "ts": row[1],
            "host": row[2],
            "method": row[3],
            "url": _redact_url_query(row[4]),
            "status": row[5],
            "content_type": row[6],
            "req_len": row[7],
            "resp_len": row[8],
        }
        if identity_col:
            item["identity"] = row[9]
        items.append(item)

    return {
        "available": True,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items,
    }


@router.get("/traffic/{traffic_id}")
def get_project_traffic_exchange(
    project_id: str,
    traffic_id: str,
    request: Request,
    container: Services,
    response: Response,
):
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.database.connection() as conn:
        get_project(conn, project_id)

    _validate_project_id(project_id)
    if not _EXCHANGE_ID.fullmatch(traffic_id):
        raise HTTPException(404, f"traffic exchange not found: {traffic_id}")
    if traffic.root() is None:
        raise HTTPException(404, "traffic recording is not enabled")

    try:
        raw = traffic.exchange(project_id, traffic_id)
    except repo.SolvingConflict as exc:
        raise HTTPException(404, str(exc)) from None
    except sqlite3.Error:
        raise HTTPException(503, "traffic store temporarily unavailable") from None

    rendered: dict[str, Any] = {
        "id": raw["id"],
        "method": raw["method"],
        "url": _redact_url_query(raw.get("url")),
        "status": raw["status"],
    }
    for side, key in (("request", "req"), ("response", "resp")):
        total, readable = raw[f"{key}_len"], raw[f"{key}_stored"]
        head = _redact_cli_head(raw[f"{key}_head"])
        text, shown = traffic.render(
            head, raw[f"{key}_body"], total, traffic.PREVIEW[side]
        )
        if shown < readable:
            text += (
                f"\n…[可读 {readable} 字节，已显示 {shown} 字节；用 traffic_blob"
                f"(id={traffic_id!r}, side={side!r}, offset={shown}) 继续读取]"
            )
        if note := traffic.incomplete_note(raw, key):
            text += f"\n…[{note}]"
        rendered[side] = text

    return {
        **rendered,
        "ts": raw.get("ts"),
        "host": raw.get("host"),
        "content_type": raw.get("content_type"),
        "req_len": raw.get("req_len"),
        "resp_len": raw.get("resp_len"),
        "req_state": raw.get("req_state"),
        "resp_state": raw.get("resp_state"),
    }


@router.get("/telemetry")
def get_project_telemetry(
    project_id: str,
    request: Request,
    container: Services,
    response: Response,
):
    same_origin(request)
    response.headers["Cache-Control"] = "no-store"
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        runs = list_runs(conn, project_id)

        policy = None
        try:
            policy = policy_engine.current_policy(conn, project_id)
        except (OperationalError, ProgrammingError) as exc:
            if not repo.is_missing_table_error(exc):
                raise

        if policy is None:
            try:
                row = conn.execute(
                    select(
                        t.investigation_projects.c.token_budget_limit,
                        t.investigation_projects.c.deadline_budget_seconds,
                    ).where(t.investigation_projects.c.project_id == project_id)
                ).fetchone()
                if row is not None:
                    token_limit, deadline_budget = row[0], row[1]
                    if token_limit or deadline_budget:
                        policy = SimpleNamespace(
                            token_budget_limit=token_limit,
                            wall_clock_limit_seconds=deadline_budget,
                        )
            except (OperationalError, ProgrammingError) as exc:
                if not repo.is_missing_table_error(exc):
                    raise

        observations_by_run, primitives_by_run, findings_by_run, facts_by_run = (
            runtime_telemetry.load_run_output_counts(conn, project_id, runs)
        )

    telemetry = runtime_telemetry.render_runtime_telemetry(
        project,
        runs,
        policy=policy,
        observations_by_run=observations_by_run,
        primitives_by_run=primitives_by_run,
        findings_by_run=findings_by_run,
        facts_by_run=facts_by_run,
    )
    return {
        "project_id": project_id,
        "run_count": len(runs),
        **telemetry,
    }
