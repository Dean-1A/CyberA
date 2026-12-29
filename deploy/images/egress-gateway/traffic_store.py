"""Per-project traffic store written by the recording gateway.

One directory per project: ``index.sqlite`` (WAL) plus ``blobs/<2 hex>/<sha256>``.
Plain Python with no mitmproxy import, so the Server's tests can build real stores from it.
"""

import hashlib
import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

LOG = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts ON exchanges(ts);
CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT,
  req_state TEXT,
  resp_state TEXT
);
CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE TABLE IF NOT EXISTS stream_messages (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  exchange_id TEXT NOT NULL,
  seq         INTEGER NOT NULL,
  ts          INTEGER NOT NULL,
  direction   TEXT NOT NULL,
  opcode      TEXT NOT NULL DEFAULT 'text',
  body        BLOB NOT NULL,
  body_len    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stream_ex ON stream_messages(exchange_id, seq);
"""
# trigram matches any substring of 3+ characters, CJK included. The index is
# contentless (text lives in exchange_bodies). Rows are never deleted one by one
# (a project's store is removed as a directory), so contentless_delete, which
# needs SQLite 3.43 and is absent from Debian bookworm's 3.40, is not used.
FTS_SCHEMA = (
    "CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts "
    "USING fts5(content, tokenize='trigram', content='')"
)

MAX_INLINE_BODY = 256 * 1024
BLOB_PREVIEW = 8 * 1024
MAX_INDEX_BODY = 4 * 1024 * 1024
MAX_STREAM_MSG_BYTES = 256 * 1024
MAX_STREAM_MSGS_PER_EXCHANGE = 2000
DEFAULT_MAX_PROJECT_BLOB_BYTES = 512 * 1024 * 1024
UNATTRIBUTED = "_unattributed"
PROJECT_DIR = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$")
BINARY_TYPES = (
    "image/", "audio/", "video/", "font/",
    "application/octet-stream", "application/zip", "application/gzip",
    "application/x-gzip", "application/x-tar", "application/x-7z-compressed",
    "application/x-rar", "application/pdf", "application/x-msdownload",
    "application/vnd.android.package-archive", "application/java-archive",
    "application/wasm", "application/x-shockwave-flash",
)
_NUMERIC = re.compile(r"^\d+$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_LONG = re.compile(r"^[A-Za-z0-9_-]{24,}$")


# Body completeness: NULL / "complete" holds every byte; "truncated" is a
# streamed body of which only a bounded prefix was captured; "evicted" lost its
# spilled blob to the disk quota and keeps only the inline preview.
BODY_STATES = ("complete", "truncated", "evicted")
STATE_COLUMNS = ("req_state", "resp_state")


@dataclass(frozen=True)
class Exchange:
    id: str
    ts: int
    host: str
    method: str
    url: str
    path: str
    status: int
    req_head: str
    req_body: bytes
    req_type: str
    resp_head: str
    resp_body: bytes
    resp_type: str
    # A streamed body keeps only a prefix; *_total is the number of bytes
    # actually sent (None when the body is whole or even that is unknown).
    # req_len/resp_len are therefore the decoded body length for a whole body
    # (what response-length comparisons need) and the bytes on the wire for a
    # truncated one, whose decoded length was never seen.
    resp_state: str = "complete"
    resp_total: int | None = None
    req_state: str = "complete"
    req_total: int | None = None


@dataclass(frozen=True)
class StreamMessage:
    exchange_id: str
    seq: int
    ts: int
    direction: str  # "client" | "server"
    opcode: str     # "text" | "binary"
    body: bytes


_SCHEME_AUTH_HEADERS = frozenset({"authorization", "proxy-authorization"})
_DIRECT_SECRET_HEADERS = frozenset({"x-api-key", "api-key", "x-auth-token", "x-access-token"})


def redact_fts_head(head: str) -> str:
    """Exclude raw header credential secrets from FTS while keeping header/cookie names searchable."""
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
            pairs = [
                f"{p.strip().partition('=')[0].strip()}=<redacted>" if "=" in p else "<redacted>"
                for p in stripped.split(";")
                if p.strip()
            ]
            out.append(f"{name}: {'; '.join(pairs)}{ending}")
        elif lowered == "set-cookie":
            first, semi, rest = stripped.partition(";")
            cname, eq, _ = first.strip().partition("=")
            masked = f"{cname.strip()}=<redacted>" if eq else "<redacted>"
            out.append(f"{name}: {masked}{';' + rest if semi else ''}{ending}")
        elif lowered in _SCHEME_AUTH_HEADERS:
            scheme, has_space, _ = stripped.partition(" ")
            masked = f"{scheme} <redacted>" if has_space and scheme else "<redacted>"
            out.append(f"{name}: {masked}{ending}")
        elif lowered in _DIRECT_SECRET_HEADERS:
            out.append(f"{name}: <redacted>{ending}")
        else:
            out.append(line)
    return "".join(out)


def template_path(path: str) -> str:
    """Collapse identifiers in a URL path into canonical placeholders."""
    if not path:
        return "/"
    segments = path.split("/")
    for i, segment in enumerate(segments):
        if not segment:
            continue
        if _NUMERIC.match(segment):
            segments[i] = "{id}"
        elif _UUID.match(segment):
            segments[i] = "{uuid}"
        elif _HEX.match(segment):
            segments[i] = "{hex}"
        elif _LONG.match(segment):
            segments[i] = "{token}"
    return "/".join(segments)


def is_binary(content_type: str, body: bytes) -> bool:
    kind = (content_type or "").split(";", 1)[0].strip().lower()
    if kind.startswith(BINARY_TYPES):
        return True
    return b"\0" in body[:512]  # Mislabeled or missing types.


def truncate_utf8(body: bytes, limit: int) -> bytes:
    """Cut without splitting a multi-byte character."""
    if len(body) <= limit:
        return body
    cut = body[:limit]
    try:
        cut.decode()
    except UnicodeDecodeError as exc:
        if exc.reason == "unexpected end of data":
            return cut[: exc.start]
    return cut  # Valid, or invalid earlier in the text: keep the byte cut.


def binary_tag(content_type: str, body: bytes) -> bytes:
    kind = (content_type or "").strip() or "application/octet-stream"
    return f"[binary {kind}, {len(body)} bytes, magic={body[:4].hex()}]".encode()


class TrafficStore:
    """Writer for every project directory under one root. Single-threaded use."""

    def __init__(self, root, *, max_project_blob_bytes: int = DEFAULT_MAX_PROJECT_BLOB_BYTES):
        self.root = Path(root)
        self.max_project_blob_bytes = max(0, int(max_project_blob_bytes))
        self._open = {}  # project -> (connection, full-text available, index path)

    def directory(self, project: str) -> Path:
        if not PROJECT_DIR.match(project):
            raise ValueError(f"invalid project directory name: {project!r}")
        return self.root / project

    def _connection(self, project):
        cached = self._open.get(project)
        if cached and cached[2].exists():
            return cached[0], cached[1]
        if cached:  # The project directory was deleted underneath us.
            cached[0].close()
        directory = self.directory(project)
        directory.mkdir(parents=True, exist_ok=True)
        index = directory / "index.sqlite"
        conn = sqlite3.connect(index, isolation_level=None, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.executescript(SCHEMA)
        existing = {row[1] for row in conn.execute("PRAGMA table_info(exchange_bodies)")}
        for column in STATE_COLUMNS:
            if column not in existing:  # Stores written before completeness states.
                conn.execute(f"ALTER TABLE exchange_bodies ADD COLUMN {column} TEXT")
        try:
            conn.execute(FTS_SCHEMA)
            fts = True
        except sqlite3.OperationalError as exc:
            LOG.warning("traffic full-text index unavailable for %s: %s", project, exc)
            fts = False
        self._open[project] = (conn, fts, index)
        return conn, fts

    def _spill(self, project, body: bytes, content_type: str):
        """Return (inline bytes, blob hash or None, text for the full-text index)."""
        if not body:
            return b"", None, ""
        text = not is_binary(content_type, body)
        index = body[:MAX_INDEX_BODY].decode(errors="replace") if text else ""
        if len(body) <= MAX_INLINE_BODY:
            return body, None, index
        digest = hashlib.sha256(body).hexdigest()
        path = self.directory(project) / "blobs" / digest[:2] / digest
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            partial = path.with_suffix(".part")
            partial.write_bytes(body)
            partial.replace(path)
        preview = truncate_utf8(body, BLOB_PREVIEW) if text else binary_tag(content_type, body)
        return preview, digest, index

    def write(self, project: str, exchanges: list[Exchange]) -> None:
        conn, fts = self._connection(project)
        rows = []
        for item in exchanges:
            # Blob files are written before the transaction, outside the write lock.
            request = self._spill(project, item.req_body, item.req_type)
            response = self._spill(project, item.resp_body, item.resp_type)
            rows.append((item, request, response))
        conn.execute("BEGIN IMMEDIATE")
        try:
            for item, request, response in rows:
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,"
                    "status,content_type,req_len,resp_len) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (item.id, item.ts, item.host, item.method, template_path(item.path),
                     item.url, item.status, item.resp_type,
                     len(item.req_body) if item.req_total is None else item.req_total,
                     len(item.resp_body) if item.resp_total is None else item.resp_total),
                )
                if not cursor.rowcount:
                    continue  # A replayed id is already stored.
                rowid = cursor.lastrowid
                conn.execute(
                    "INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,"
                    "resp_body,resp_blob,req_state,resp_state) VALUES(?,?,?,?,?,?,?,?,?)",
                    (item.id, item.req_head, request[0], request[1],
                     item.resp_head, response[0], response[1],
                     item.req_state if item.req_state in BODY_STATES else "complete",
                     item.resp_state if item.resp_state in BODY_STATES else "complete"),
                )
                for digest in {request[1], response[1]} - {None}:
                    conn.execute(
                        "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                        (digest, item.id),
                    )
                if fts:
                    # Fed from memory: a spilled body is searchable in full; auth header values are masked.
                    content = "\n".join(
                        (
                            item.url,
                            redact_fts_head(item.req_head),
                            request[2],
                            redact_fts_head(item.resp_head),
                            response[2],
                        )
                    )
                    conn.execute(
                        "INSERT INTO ex_fts(rowid,content) VALUES(?,?)", (rowid, content)
                    )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        if self.max_project_blob_bytes > 0 and any(
            req[1] or resp[1] for _, req, resp in rows
        ):
            self.prune_blobs(project)

    def write_messages(self, project: str, messages: list[StreamMessage]) -> None:
        if not messages:
            return
        conn, _ = self._connection(project)
        conn.execute("BEGIN IMMEDIATE")
        try:
            for msg in messages:
                if msg.seq >= MAX_STREAM_MSGS_PER_EXCHANGE:
                    continue
                raw = msg.body or b""
                stored = (
                    truncate_utf8(raw, MAX_STREAM_MSG_BYTES)
                    if msg.opcode == "text"
                    else raw[:MAX_STREAM_MSG_BYTES]
                )
                conn.execute(
                    "INSERT INTO stream_messages(exchange_id,seq,ts,direction,opcode,body,body_len) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (
                        msg.exchange_id,
                        msg.seq,
                        msg.ts,
                        "client" if msg.direction == "client" else "server",
                        "binary" if msg.opcode == "binary" else "text",
                        stored,
                        len(raw),
                    ),
                )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    def prune_blobs(self, project: str, max_bytes: int | None = None) -> int:
        """Evict oldest spilled blob files once a project exceeds its disk quota.

        Inline 8 KiB previews and FTS index entries remain intact; blob files
        and their pointers are cleared and the bodies marked "evicted".
        """
        limit = self.max_project_blob_bytes if max_bytes is None else max_bytes
        if limit <= 0:
            return 0
        blob_root = self.directory(project) / "blobs"
        if not blob_root.is_dir():
            return 0
        files = []
        total = 0
        for p in blob_root.rglob("*"):
            if not p.is_file() or p.suffix == ".part":
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            total += st.st_size
            files.append((st.st_mtime_ns, st.st_size, p))
        if total <= limit:
            return 0
        files.sort(key=lambda item: item[0])  # Oldest first
        evicted: list[str] = []
        for _, size, path in files:
            if total <= limit:
                break
            try:
                path.unlink()
            except OSError:
                continue
            total -= size
            evicted.append(path.name)
        if evicted:
            conn, _ = self._connection(project)
            conn.execute("BEGIN IMMEDIATE")
            try:
                for digest in evicted:
                    # A truncated prefix that loses its blob is no more readable
                    # than an evicted body; both now hold the inline preview only.
                    # blob_refs (keyed by hash) names the rows; the body columns
                    # themselves are not indexed.
                    owners = "id IN (SELECT exchange_id FROM blob_refs WHERE hash = ?)"
                    for side in ("req", "resp"):
                        conn.execute(
                            f"UPDATE exchange_bodies SET {side}_blob = NULL, "
                            f"{side}_state = 'evicted' WHERE {owners} AND {side}_blob = ?",
                            (digest, digest),
                        )
                    conn.execute("DELETE FROM blob_refs WHERE hash = ?", (digest,))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return len(evicted)

    def close(self):
        for conn, _, _ in self._open.values():
            conn.close()
        self._open.clear()
