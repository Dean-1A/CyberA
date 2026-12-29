"""Read-only access to a DAST project's recorded traffic.

The recording egress gateway writes ``<CYBER_AGENT_TRAFFIC_DIR>/<project_id>/``
(``index.sqlite`` plus ``blobs/``; see deploy/images/egress-gateway/traffic_store.py).
Exposes ``traffic_search``, ``traffic_get``, and ``traffic_blob`` live tools;
``traffic_blob`` addresses a body by exchange id and side, so it pages through
inline bodies too and never reads outside this project.
"""

import hashlib
import json
import logging
import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import Field

from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.kinds import (
    CONCLUDE_KINDS,
    DECIDE_KINDS,
    EXECUTE_KINDS,
)
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.prompting import tool_description

LOG = logging.getLogger(__name__)
TOOLS = ("traffic_search", "traffic_get", "traffic_blob", "traffic_messages")
EXCHANGE_ID = r"^[0-9]{1,12}-[0-9a-f]{8}$"
MIN_TRIGRAM = 3
MAX_BLOB_READ = 8 * 1024
BINARY_HEX = 512
PREVIEW = {"request": 2 * 1024, "response": 4 * 1024}
MAX_HEAD = 16 * 1024  # Keeps a tool receipt bounded even with huge cookies.
BINARY_TYPES = (
    "image/", "audio/", "video/", "font/",
    "application/octet-stream", "application/zip", "application/gzip",
    "application/x-gzip", "application/x-tar", "application/x-7z-compressed",
    "application/x-rar", "application/pdf", "application/x-msdownload",
    "application/vnd.android.package-archive", "application/java-archive",
    "application/wasm", "application/x-shockwave-flash",
)


def root() -> Path | None:
    value = os.getenv("CYBER_AGENT_TRAFFIC_DIR", "").strip()
    return Path(value) if value else None


class TrafficSearch(StrictModel):
    host: str = Field(
        min_length=1, max_length=2048,
        description="必填：主机、host:port 或完整 URL，例如 app.example.com、10.0.0.5:8080",
    )
    url_contains: str | None = Field(
        default=None, max_length=2048, description="URL 子串，例如 /api/ 或 login"
    )
    body_contains: str | None = Field(
        default=None, min_length=MIN_TRIGRAM, max_length=1000,
        description="在请求/响应头与正文中全文检索的子串，至少 3 个字符，支持中文",
    )
    page: int = Field(default=0, ge=0, le=1000, description="页码，从 0 开始，按时间倒序")
    limit: int = Field(default=3, ge=1, le=10, description="每页条数，默认 3，最多 10")


class TrafficGet(StrictModel):
    id: str = Field(pattern=EXCHANGE_ID, description="traffic_search 返回的 id")


class TrafficBlob(StrictModel):
    id: str = Field(pattern=EXCHANGE_ID, description="traffic_search 返回的 id")
    side: Literal["request", "response"] = "response"
    offset: int = Field(default=0, ge=0, description="起始字节偏移")
    length: int = Field(
        default=MAX_BLOB_READ, ge=1, le=MAX_BLOB_READ, description="本次读取字节数，最多 8192"
    )


class TrafficMessages(StrictModel):
    id: str = Field(pattern=EXCHANGE_ID, description="WebSocket 握手流量的 id")
    direction: Literal["all", "client", "server"] = "all"
    offset: int = Field(default=0, ge=0, description="起始帧序号偏移")
    limit: int = Field(default=20, ge=1, le=50, description="每次返回帧数，最多 50")


MODELS = {
    "traffic_search": TrafficSearch,
    "traffic_get": TrafficGet,
    "traffic_blob": TrafficBlob,
    "traffic_messages": TrafficMessages,
}


def live_tool_specs(kind):
    if root() is None or kind not in EXECUTE_KINDS | CONCLUDE_KINDS | DECIDE_KINDS:
        return []
    return [
        {"name": name, "description": tool_description(name),
         "input_schema": model.model_json_schema()}
        for name, model in MODELS.items()
    ]


def handle_live_tool(project, invocation):
    name = invocation.tool_name
    if name not in MODELS:
        return None
    args = MODELS[name].model_validate(invocation.arguments)
    if name == "traffic_search":
        return search(project.id, args)
    if name == "traffic_get":
        return get(project.id, args.id)
    if name == "traffic_messages":
        return messages(project.id, args)
    return blob(project.id, args.id, args.side, args.offset, args.length)


def project_dir(project_id) -> Path:
    base = root()
    if base is None:
        raise repo.SolvingConflict("流量录制未启用")
    return base / project_id


def remove_project(project_id):
    """Best effort, after the project row is gone; snapshots live elsewhere."""
    base = root()
    if base is not None:
        shutil.rmtree(base / project_id, ignore_errors=True)


def publish_json(path, payload):
    """Atomically replace a file the gateway reads, so it never sees a partial
    one. Failures are logged, not raised: the gateway keeps its last copy."""
    staged = path.with_name(f".{path.name}.{os.getpid()}.{uuid4().hex[:8]}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        staged.write_text(json.dumps(payload, indent=1) + "\n")
        os.replace(staged, path)
    except OSError as exc:
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
        LOG.warning("cannot publish %s: %s", path, exc)
        return False
    return True


def _connect(project_id):
    index = project_dir(project_id) / "index.sqlite"
    if not index.exists():
        return None
    conn = sqlite3.connect(index, timeout=5)
    conn.execute("PRAGMA query_only=ON")
    return conn


def is_binary(content_type, body: bytes) -> bool:
    kind = (content_type or "").split(";", 1)[0].strip().lower()
    return kind.startswith(BINARY_TYPES) or b"\0" in body[:512]


def _cut_utf8(data: bytes) -> bytes:
    try:
        data.decode()
    except UnicodeDecodeError as exc:
        if exc.reason == "unexpected end of data":
            return data[: exc.start]
    return data


def _like(text):
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def normalize_host(raw):
    raw = raw.strip()
    if "://" in raw:
        parts = urlsplit(raw)
    else:
        parts = urlsplit("//" + raw)
    try:
        host, port = parts.hostname, parts.port
    except ValueError:
        raise repo.SolvingConflict(f"无效端口：{raw!r}") from None
    if not host:
        raise repo.SolvingConflict(f"无法解析 host：{raw!r}")
    return host.lower(), port


def search(project_id, args: TrafficSearch):
    host, port = normalize_host(args.host)
    where, params = ["host = ?"], [host]
    if port is not None:
        # Stored URLs omit default ports; "%" stands for any scheme.
        authority = f"[{host}]" if ":" in host else host
        prefixes = [f"%://{authority}:{port}"]
        prefixes += {443: [f"https://{authority}"], 80: [f"http://{authority}"]}.get(port, [])
        where.append("(" + " OR ".join(["url LIKE ? OR url LIKE ? OR url LIKE ?"] * len(prefixes)) + ")")
        for prefix in prefixes:
            params += [prefix + "/%", prefix + "?%", prefix]
    if args.url_contains:
        where.append("(url LIKE ? ESCAPE '\\' OR url_template LIKE ? ESCAPE '\\')")
        params += [_like(args.url_contains)] * 2
    conn = _connect(project_id)
    if conn is None:
        return {"results": [], "message": "本项目尚无录制流量。"}
    with closing(conn):
        if args.body_contains:
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'ex_fts'").fetchone():
                raise repo.SolvingConflict("当前录制库没有全文索引，body_contains 不可用")
            where.append("rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)")
            params.append('"' + args.body_contains.replace('"', '""') + '"')
        rows = conn.execute(
            "SELECT id, method, url, status, resp_len FROM exchanges WHERE "
            + " AND ".join(where)
            + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            [*params, args.limit, args.page * args.limit],
        ).fetchall()
    results = [
        {"id": r[0], "method": r[1], "url": r[2], "status": r[3], "resp_len": r[4]}
        for r in rows
    ]
    return {"results": results} if results else {"results": [], "message": "没有匹配的流量。"}


_COLUMNS = (
    "id", "ts", "host", "method", "url", "status", "content_type", "req_len",
    "resp_len", "req_head", "req_body", "req_blob", "resp_head", "resp_body", "resp_blob",
)


def _row(conn, exchange_id):
    base = (
        "SELECT e.id, e.ts, e.host, e.method, e.url, e.status, e.content_type, "
        "e.req_len, e.resp_len, b.req_head, b.req_body, b.req_blob, b.resp_head, "
        "b.resp_body, b.resp_blob{} FROM exchanges e JOIN exchange_bodies b "
        "ON b.id = e.id WHERE e.id = ?"
    )
    try:
        row = conn.execute(base.format(", b.req_state, b.resp_state"), (exchange_id,)).fetchone()
        return None if row is None else dict(zip((*_COLUMNS, "req_state", "resp_state"), row))
    except sqlite3.OperationalError:  # A store from before completeness states.
        row = conn.execute(base.format(""), (exchange_id,)).fetchone()
        return None if row is None else dict(zip(_COLUMNS, row))


def known_ids(project_id, exchange_ids) -> set[str]:
    """Which of ``exchange_ids`` this project's traffic store holds."""
    ids = list(exchange_ids)
    conn = _connect(project_id) if ids else None
    if conn is None:
        return set()
    with closing(conn):
        marks = ",".join("?" * len(ids))
        return {row[0] for row in conn.execute(f"SELECT id FROM exchanges WHERE id IN ({marks})", ids)}


def exchange(project_id, exchange_id, *, full=False):
    """One exchange. Bodies are inline bytes (a preview when spilled to a blob)
    unless ``full``, which reads and hash-checks the blob.

    Each side carries ``<side>_state``: "complete", "truncated" (a streamed body
    of which only a prefix was recorded) or "evicted" (the spilled body was
    removed by the disk quota; only the inline preview is left), and
    ``<side>_stored``, how many of its ``<side>_len`` bytes can be read."""
    conn = _connect(project_id)
    item = None
    if conn is not None:
        with closing(conn):
            item = _row(conn, exchange_id)
    if item is None:
        raise repo.SolvingConflict(f"本项目没有流量记录 {exchange_id}")
    for side in ("req", "resp"):
        inline = bytes(item[f"{side}_body"] or b"")
        digest, total = item[f"{side}_blob"], item[f"{side}_len"] or 0
        state = item.get(f"{side}_state") or (
            # Legacy eviction left no state: a blob-less body shorter than its length.
            "evicted" if digest is None and total > len(inline) else "complete"
        )
        item[f"{side}_state"] = state
        item[f"{side}_body"] = inline
        item[f"{side}_stored"] = len(inline)
        if digest:
            path = _blob_path(project_id, digest)
            item[f"{side}_stored"] = path.stat().st_size
            if full:
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != digest or (
                    state == "complete" and len(data) != total
                ):
                    raise repo.SolvingConflict("流量正文文件已损坏")
                item[f"{side}_body"] = data
    return item


def incomplete_note(item, key):
    """Why a body cannot be read in full, or None."""
    state, total, stored = item[f"{key}_state"], item[f"{key}_len"], item[f"{key}_stored"]
    if state == "truncated":
        return (
            f"正文共 {total} 字节，经流式转发只录制了前 {stored} 字节，其余未录制"
            if total else "正文经流式转发，未能录制"
        )
    if state == "evicted":
        return f"正文共 {total} 字节，原文已因录制磁盘配额被清理，只剩 {stored} 字节预览"
    return None


def _blob_path(project_id, digest):
    path = project_dir(project_id) / "blobs" / digest[:2] / digest
    if not path.is_file():
        raise repo.SolvingConflict("流量正文文件缺失")
    return path


REDACTED_HEADER_VALUE = "<redacted>"
_SCHEME_AUTH_HEADERS = frozenset({"authorization", "proxy-authorization"})
_DIRECT_SECRET_HEADERS = frozenset({"x-api-key", "api-key", "x-auth-token", "x-access-token"})


def _redact_cookie_pairs(raw: str) -> str:
    parts = []
    for item in raw.split(";"):
        stripped = item.strip()
        if not stripped:
            continue
        name, sep, _ = stripped.partition("=")
        parts.append(f"{name.strip()}={REDACTED_HEADER_VALUE}" if sep else REDACTED_HEADER_VALUE)
    return "; ".join(parts) if parts else REDACTED_HEADER_VALUE


def _redact_set_cookie(raw: str) -> str:
    first, sep, rest = raw.partition(";")
    name, eq, _ = first.strip().partition("=")
    masked = f"{name.strip()}={REDACTED_HEADER_VALUE}" if eq else REDACTED_HEADER_VALUE
    return f"{masked};{rest}" if sep else masked


def redact_head(head: str) -> str:
    """Mask credential values in HTTP headers while keeping names, schemes and cookie flags."""
    if not head:
        return head
    lines = head.splitlines(keepends=True)
    if len(lines) <= 1:
        return head
    out = [lines[0]]
    for line in lines[1:]:
        ending = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
        body = line[: len(line) - len(ending)] if ending else line
        name, sep, value = body.partition(":")
        if not sep:
            out.append(line)
            continue
        lowered = name.strip().lower()
        stripped = value.strip()
        if lowered == "cookie":
            out.append(f"{name}: {_redact_cookie_pairs(stripped)}{ending}")
        elif lowered == "set-cookie":
            out.append(f"{name}: {_redact_set_cookie(stripped)}{ending}")
        elif lowered in _SCHEME_AUTH_HEADERS:
            scheme, has_space, _ = stripped.partition(" ")
            masked = f"{scheme} {REDACTED_HEADER_VALUE}" if has_space and scheme else REDACTED_HEADER_VALUE
            out.append(f"{name}: {masked}{ending}")
        elif lowered in _DIRECT_SECRET_HEADERS:
            out.append(f"{name}: {REDACTED_HEADER_VALUE}{ending}")
        else:
            out.append(line)
    return "".join(out)


def content_type(head):
    for line in head.splitlines()[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "content-type":
            return value.strip()
    return ""


def render(head, inline: bytes, total, limit):
    """Head (with credential values redacted), blank line, then up to ``limit`` body bytes."""
    head, kind = redact_head(head)[:MAX_HEAD], content_type(head)
    if total > len(inline) and inline.startswith(b"[binary "):
        return f"{head}\n{inline.decode()}", 0  # The store's tag for a spilled binary.
    if inline and is_binary(kind, inline):
        tag = f"[binary {kind or 'application/octet-stream'}, {total} bytes, magic={inline[:4].hex()}]"
        return f"{head}\n{tag}", 0
    shown = _cut_utf8(inline[:limit])
    return f"{head}\n{shown.decode(errors='replace')}", len(shown)


def get(project_id, exchange_id):
    item = exchange(project_id, exchange_id)
    result = {"id": item["id"], "method": item["method"], "url": item["url"],
              "status": item["status"]}
    for side, key in (("request", "req"), ("response", "resp")):
        total, readable = item[f"{key}_len"], item[f"{key}_stored"]
        text, shown = render(item[f"{key}_head"], item[f"{key}_body"], total, PREVIEW[side])
        if shown < readable:
            text += (
                f"\n…[可读 {readable} 字节，已显示 {shown} 字节；用 traffic_blob"
                f"(id={exchange_id!r}, side={side!r}, offset={shown}) 继续读取]"
            )
        if note := incomplete_note(item, key):
            text += f"\n…[{note}]"
        result[side] = text
    return result


def blob(project_id, exchange_id, side, offset, length):
    key = "req" if side == "request" else "resp"
    item = exchange(project_id, exchange_id)
    total, readable = item[f"{key}_len"], item[f"{key}_stored"]
    note = incomplete_note(item, key)
    status = {"complete": False, "readable": readable, "message": note} if note else {}
    if offset >= readable:
        message = note or f"偏移 {offset} 超出正文长度 {total}。"
        return {"id": exchange_id, "side": side, "offset": offset, "total": total,
                "content": "", **status, "message": message}
    if item[f"{key}_blob"]:
        with _blob_path(project_id, item[f"{key}_blob"]).open("rb") as handle:
            handle.seek(offset)
            chunk = handle.read(length)
    else:
        chunk = item[f"{key}_body"][offset : offset + length]
    if is_binary("", chunk):
        chunk = chunk[:BINARY_HEX]
        content, encoding = chunk.hex(), "hex"
    else:
        chunk = _cut_utf8(chunk) or chunk
        content, encoding = chunk.decode(errors="replace"), "text"
    end = offset + len(chunk)
    return {"id": exchange_id, "side": side, "offset": offset, "length": len(chunk),
            "total": total, "encoding": encoding, "content": content, **status,
            **({"next_offset": end} if end < readable else {})}


def messages(project_id, args: TrafficMessages):
    """Read recorded WebSocket frames belonging to one handshake exchange."""
    conn = _connect(project_id)
    if conn is None:
        return {"id": args.id, "messages": [], "message": "本项目尚无录制流量。"}
    with closing(conn):
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='stream_messages'"
        ).fetchone()
        if not has_table:
            return {"id": args.id, "messages": [], "message": "当前录制库不含 WebSocket 帧记录。"}
        where = ["exchange_id = ?"]
        params: list = [args.id]
        if args.direction != "all":
            where.append("direction = ?")
            params.append(args.direction)
        total = conn.execute(
            "SELECT COUNT(*) FROM stream_messages WHERE " + " AND ".join(where),
            params,
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT seq, ts, direction, opcode, body, body_len FROM stream_messages "
            "WHERE " + " AND ".join(where) + " ORDER BY seq ASC LIMIT ? OFFSET ?",
            [*params, args.limit, args.offset],
        ).fetchall()
    items = []
    for seq, ts, direction, opcode, raw_body, body_len in rows:
        data = bytes(raw_body or b"")
        if opcode == "binary" or is_binary("", data):
            preview = data[:BINARY_HEX].hex()
            encoding = "hex"
            truncated = len(data) > BINARY_HEX or body_len > len(data)
        else:
            cut = _cut_utf8(data[:1024])
            preview = cut.decode(errors="replace")
            encoding = "text"
            truncated = len(cut) < body_len
        items.append({
            "seq": seq,
            "ts": ts,
            "direction": direction,
            "opcode": opcode,
            "encoding": encoding,
            "body_len": body_len,
            "truncated": truncated,
            "content": preview,
        })
    end = args.offset + len(items)
    return {
        "id": args.id,
        "direction": args.direction,
        "total": total,
        "offset": args.offset,
        "messages": items,
        **({"next_offset": end} if end < total else {}),
    }
