"""Persistent report attachments, independent of the lifetime of a Worker."""

import codecs
import hashlib
import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone

from cyber_agent.reports import storage
from cyber_agent.reports.profiles import report_sections
from cyber_agent.reports.storage import (
    ManifestIntegrityError,
    freeze_report_manifest,
    load_report_revision,
)

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 24 * 1024 * 1024
MAX_FILES = 64

DELIVERY_MODE_EXTERNAL = "external_delivery"
DELIVERY_MODE_INTERNAL = "internal_audit"
VALID_DELIVERY_MODES = frozenset({DELIVERY_MODE_EXTERNAL, DELIVERY_MODE_INTERNAL})


class RedactionLeakageError(ManifestIntegrityError):
    """Raised when post-redaction checks detect residual sensitive markers in external delivery."""


_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_INTERNAL_IDENTITY_LINE_RE = re.compile(
    r"(?im)^[ \t]*x-cyberagent-identity\s*:\s*[^\r\n]*$"
)
_INTERNAL_IDENTITY_INLINE_RE = re.compile(
    r"(?i)x-cyberagent-identity(?:\s*:\s*[^\"'\r\n]+)?"
)
_SENSITIVE_HEADER_NAMES = (
    r"authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|x-auth-token|x-access-token|x-session-token|"
    r"x-csrf-token|x-xsrf-token"
)
_COOKIE_ATTR_NAMES = frozenset({
    "path",
    "domain",
    "expires",
    "max-age",
    "samesite",
    "priority",
    "partitioned",
})
_AUTH_SCHEME_RE = re.compile(
    r"^(?:Bearer|Basic|Digest|Token|ApiKey|Api-Key|OAuth|MAC|"
    r"AWS4-HMAC-SHA256|Negotiate|NTLM)[ \t]+(.+)$",
    re.IGNORECASE,
)
_INLINE_AUTH_SCHEME_TOKEN_RE = re.compile(
    r"^(?:Bearer|Basic|Digest|Token|ApiKey|Api-Key|OAuth|MAC|"
    r"AWS4-HMAC-SHA256|Negotiate|NTLM)[ \t]+([A-Za-z0-9._~+/=:-]+)",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"^(?:<[^>\r\n]+>|\{[^}\r\n]+\}|\([^)\r\n]+\)|\[REDACTED\])$"
)
_PARTIAL_REDACTED_RE = re.compile(r"^\[REDACTED\][ \t]+[A-Za-z0-9._~+/=:-]+")
_HEADER_CONTINUATION_RE = re.compile(r"(?:[ \t]+[A-Za-z0-9._~+/=:-]+)+")
_COOKIE_PAIR_RE = re.compile(r"\b([A-Za-z0-9_.-]+)=([^\s;,\"'<>(){}]+)")
_COOKIE_INLINE_VALUE_RE = re.compile(
    r"[A-Za-z0-9_.-]+=[^\s;,\"'<>(){}]*"
    r"(?:[ \t]*;[ \t]*[A-Za-z0-9_.-]+(?:=[^\s;,\"'<>(){}]*)?)*"
)
_HEADER_LINE_RE = re.compile(
    rf"(?i)^(?P<prefix>[ \t]*(?P<name>{_SENSITIVE_HEADER_NAMES})[ \t]*:[ \t]*)(?P<value>[^\r\n]*)$"
)
_QUOTED_HEADER_RE = re.compile(
    rf"(?i)(?P<q>[\"'`])(?P<prefix>[ \t]*(?P<name>{_SENSITIVE_HEADER_NAMES})[ \t]*:[ \t]*)"
    r"(?P<value>[^\"'`\r\n]+)(?P=q)"
)
_INLINE_HEADER_START_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?P<name>{_SENSITIVE_HEADER_NAMES})[ \t]*:[ \t]*"
)
_BEARER_RE = re.compile(r"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{8,})")
_CHECK_BEARER_RE = _BEARER_RE
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")
_INTERNAL_TEST_TOKEN_RE = re.compile(
    r"(?i)\b(?:cyberagent_(?:acct|account|identity|token|session)|"
    r"test_account_[a-z0-9_]*token)[a-z0-9_.:=-]*(?![\"']?\s*[:=])"
)
_KV_SECRET_KEYS = (
    r"[a-z0-9_]*password|passwd|pwd|"
    r"access_token|refresh_token|id_token|session_token|auth_token|bearer_token|api_token|"
    r"test_account_token|account_[a-z0-9_]*(?:token|cookie|secret|password)|"
    r"api_key|api_secret|client_secret|app_secret|jwt_secret|secret_key|secret_token|secret|"
    r"sessionid|jsessionid|phpsessid"
)
_KV_NON_SECRET_LITERALS = frozenset({
    "",
    "[redacted]",
    "null",
    "none",
    "nil",
    "true",
    "false",
    "undefined",
})
_KV_SECRET_RE = re.compile(
    rf"(?i)(?P<prefix>(?P<kquote>[\"'])?(?P<key>\b(?:{_KV_SECRET_KEYS})\b)"
    r"(?(kquote)(?P=kquote))[ \t]*(?P<sep>[:=])[ \t]*)"
    r"(?:"
    r"(?P<dquote>\")(?P<dval>[^\"\r\n]*)\"|"
    r"(?P<squote>')(?P<sval>[^'\r\n]*)'|"
    r"(?P<uval>(?:\[REDACTED\]|[\w.~+/=!@#$%^*:-])+)"
    r")"
)
_HTTP_HEADER_SEP_RE = re.compile(rb"(?:\r\n\r\n|\r\n\n|\n\n)")
_BINARY_FORBIDDEN_MARKERS = (
    b"x-cyberagent-identity",
    b"authorization: bearer ",
    b"-----begin private key-----",
    b"-----begin rsa private key-----",
)


def _looks_like_secret_token(value: str) -> bool:
    v = value.strip()
    if not v or v == "[REDACTED]" or _PLACEHOLDER_RE.fullmatch(v):
        return False
    if v.lower() in _KV_NON_SECRET_LITERALS:
        return False
    if not re.fullmatch(r"[A-Za-z0-9._~+/=!@#$%^*:-]{4,}", v):
        return False
    if len(v) >= 16:
        return True
    has_digit = any(c.isdigit() for c in v)
    has_sym = any(c in "-_./+=:@!$%^*~" for c in v)
    return (has_digit or has_sym) and len(v) >= 6


def _is_sensitive_scheme_credential(cred: str) -> bool:
    c = cred.strip()
    if not c or c == "[REDACTED]" or _PLACEHOLDER_RE.fullmatch(c):
        return False
    if re.fullmatch(r"[A-Za-z0-9._~+/=:-]{8,}", c):
        return True
    return _looks_like_secret_token(c)


def _has_real_cookie_pair(value: str) -> bool:
    for match in _COOKIE_PAIR_RE.finditer(value):
        k = match.group(1).lower()
        v = match.group(2).strip()
        if k in _COOKIE_ATTR_NAMES:
            continue
        if not v or v == "[REDACTED]" or _PLACEHOLDER_RE.fullmatch(v):
            continue
        return True
    return False


def _is_sensitive_header_value(header_name: str, value: str) -> bool:
    v = value.strip()
    if not v or v == "[REDACTED]" or _PLACEHOLDER_RE.fullmatch(v):
        return False
    if _PARTIAL_REDACTED_RE.match(v):
        return True
    if header_name in {"cookie", "set-cookie"}:
        return _has_real_cookie_pair(v)
    scheme_match = _AUTH_SCHEME_RE.match(v)
    if scheme_match:
        cred = scheme_match.group(1).strip()
        if _is_sensitive_scheme_credential(cred):
            return True
        if v.lower().startswith(("digest ", "aws4-hmac-sha256 ")) and _COOKIE_PAIR_RE.search(cred):
            return True
        return False
    return _looks_like_secret_token(v)


def _iter_sensitive_header_spans(text: str):
    """Yield (start, end, header_name) value spans for sensitive HTTP headers."""
    offset = 0
    for raw_line in text.splitlines(keepends=True):
        line = raw_line.rstrip("\r\n")
        line_match = _HEADER_LINE_RE.match(line)
        if line_match and _is_sensitive_header_value(
            line_match.group("name").lower(), line_match.group("value")
        ):
            yield (
                offset + line_match.start("value"),
                offset + line_match.end("value"),
                line_match.group("name").lower(),
            )
            offset += len(raw_line)
            continue

        spans: list[tuple[int, int, str]] = []
        covered: list[tuple[int, int]] = []
        for qm in _QUOTED_HEADER_RE.finditer(line):
            name = qm.group("name").lower()
            if _is_sensitive_header_value(name, qm.group("value")):
                spans.append((offset + qm.start("value"), offset + qm.end("value"), name))
                covered.append((qm.start(), qm.end()))

        for im in _INLINE_HEADER_START_RE.finditer(line):
            if any(cs <= im.start() < ce for cs, ce in covered):
                continue
            name = im.group("name").lower()
            rest = line[im.end():]
            pm = _PARTIAL_REDACTED_RE.match(rest)
            if pm:
                spans.append((offset + im.end(), offset + im.end() + pm.end(), name))
                covered.append((im.start(), im.end() + pm.end()))
                continue
            if name in {"cookie", "set-cookie"}:
                cm = _COOKIE_INLINE_VALUE_RE.match(rest)
                if cm and _has_real_cookie_pair(cm.group(0)):
                    spans.append((offset + im.end(), offset + im.end() + cm.end(), name))
                    covered.append((im.start(), im.end() + cm.end()))
                continue
            am = _INLINE_AUTH_SCHEME_TOKEN_RE.match(rest)
            if am and _is_sensitive_scheme_credential(am.group(1)):
                spans.append((offset + im.end(), offset + im.end() + am.end(), name))
                covered.append((im.start(), im.end() + am.end()))
                continue
            tm = re.match(r"^[A-Za-z0-9._~+/=!@#$%^*:-]+", rest)
            if tm and _looks_like_secret_token(tm.group(0)):
                spans.append((offset + im.end(), offset + im.end() + tm.end(), name))
                covered.append((im.start(), im.end() + tm.end()))

        spans.sort(key=lambda item: item[0])
        yield from spans
        offset += len(raw_line)


def _iter_sensitive_kv_spans(text: str):
    """Yield (start, end, key_name) value spans for sensitive key=value / key: value credentials."""
    for match in _KV_SECRET_RE.finditer(text):
        key = match.group("key").lower()
        sep = match.group("sep")
        key_quoted = match.group("kquote") is not None
        if match.group("dquote") is not None:
            val = match.group("dval")
            start, end = match.start("dval"), match.end("dval")
            val_quoted = True
        elif match.group("squote") is not None:
            val = match.group("sval")
            start, end = match.start("sval"), match.end("sval")
            val_quoted = True
        else:
            val = match.group("uval")
            start, end = match.start("uval"), match.end("uval")
            val_quoted = False

        stripped = val.strip()
        if not stripped or stripped.lower() in _KV_NON_SECRET_LITERALS or _PLACEHOLDER_RE.fullmatch(stripped):
            continue
        if sep == ":" and not key_quoted and not val_quoted:
            if not (stripped.startswith("[REDACTED]") or _looks_like_secret_token(stripped)):
                continue
        yield (start, end, key)


def _apply_redaction_spans(text: str, spans: list[tuple[int, int, str]]) -> str:
    if not spans:
        return text
    parts = []
    cursor = 0
    for start, end, _ in spans:
        if start < cursor:
            cursor = max(cursor, end)
            continue
        parts.append(text[cursor:start])
        parts.append("[REDACTED]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_header_values(text: str) -> str:
    """Cover the entire ambiguous field, including whitespace-delimited continuations."""
    spans = []
    for start, end, name in _iter_sensitive_header_spans(text):
        # A token inside unquoted prose can be followed by another word.
        # Leaving a partial value would correctly trip the final leak check.
        # Stop at an explicit field delimiter, quote, markup or end of line.
        tail = _HEADER_CONTINUATION_RE.match(text, end)
        spans.append((start, tail.end() if tail else end, name))
    return _apply_redaction_spans(text, spans)


def redact_delivery_text(text: str) -> str:
    """Apply strict external-delivery redaction to report markdown or text evidence."""
    text = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED]", text)
    text = _PRIVATE_KEY_HEADER_RE.sub("[REDACTED]", text)
    text = _INTERNAL_IDENTITY_LINE_RE.sub("[REDACTED]", text)
    text = _INTERNAL_IDENTITY_INLINE_RE.sub("[REDACTED]", text)
    text = _redact_header_values(text)
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    text = _JWT_RE.sub("[REDACTED]", text)
    text = _apply_redaction_spans(text, list(_iter_sensitive_kv_spans(text)))
    text = _INTERNAL_TEST_TOKEN_RE.sub("[REDACTED]", text)
    return text


def assert_no_sensitive_leakage(text: str, *, context: str = "") -> None:
    """Verify zero unredacted sensitive markers remain in external-delivery text."""
    label = context or "external_delivery"
    if _PRIVATE_KEY_HEADER_RE.search(text):
        raise RedactionLeakageError(f"sensitive marker leakage in {label}: private_key")
    if re.search(r"(?i)x-cyberagent-identity", text):
        raise RedactionLeakageError(
            f"sensitive marker leakage in {label}: x-cyberagent-identity"
        )
    if _JWT_RE.search(text):
        raise RedactionLeakageError(f"sensitive marker leakage in {label}: jwt")
    if _INTERNAL_TEST_TOKEN_RE.search(text):
        raise RedactionLeakageError(
            f"sensitive marker leakage in {label}: internal_test_account_token"
        )
    for _, _, header_name in _iter_sensitive_header_spans(text):
        raise RedactionLeakageError(
            f"sensitive marker leakage in {label}: header {header_name}"
        )
    if _CHECK_BEARER_RE.search(text):
        raise RedactionLeakageError(
            f"sensitive marker leakage in {label}: bearer_token"
        )
    for _, _, key_name in _iter_sensitive_kv_spans(text):
        raise RedactionLeakageError(
            f"sensitive marker leakage in {label}: credential {key_name}"
        )


def _zip_datetime(iso_timestamp: str | None) -> tuple[int, int, int, int, int, int]:
    if isinstance(iso_timestamp, str):
        try:
            dt = datetime.fromisoformat(iso_timestamp.replace("Z", "+00:00"))
            dt = dt.astimezone(timezone.utc)
            if dt.year >= 1980:
                return (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)
        except ValueError:
            pass
    return (2020, 1, 1, 0, 0, 0)


def _write_deterministic_zip_entry(
    archive: zipfile.ZipFile,
    arcname: str,
    data: bytes,
    date_time: tuple[int, int, int, int, int, int],
) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=date_time)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o600 << 16
    archive.writestr(info, data)


_TEXT_EXTENSIONS = (
    ".txt", ".md", ".log", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".yaml",
    ".yml", ".html", ".htm", ".ini", ".properties", ".rst",
)
_TEXT_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
    (codecs.BOM_UTF8, "utf-8"),
)


def _external_text_attachment(rel_path: str, data: bytes) -> bytes:
    """Decode known document encodings strictly and retain their byte order and BOM."""
    prefix = b""
    encodings = ("utf-8", "gb18030", "cp1252")
    for bom, encoding in _TEXT_BOMS:
        if data.startswith(bom):
            prefix, encodings = bom, (encoding,)
            break
    payload = data[len(prefix):]
    for encoding in encodings:
        try:
            text = payload.decode(encoding)
        except UnicodeDecodeError:
            continue
        if "\x00" in text or text.encode(encoding) != payload:
            continue
        redacted = redact_delivery_text(text)
        assert_no_sensitive_leakage(redacted, context=rel_path)
        return data if text == redacted else prefix + redacted.encode(encoding)
    raise RedactionLeakageError(f"cannot verify text document encoding: {rel_path}")


def _external_evidence(rel_path: str, data: bytes) -> bytes:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        sep_match = (
            _HTTP_HEADER_SEP_RE.search(data)
            if rel_path.lower().endswith(".http")
            else None
        )
        if sep_match is not None:
            head_bytes = data[: sep_match.start()]
            sep_bytes = sep_match.group(0)
            body_bytes = data[sep_match.end() :]
            head_text = head_bytes.decode("utf-8", errors="replace")
            redacted_head = redact_delivery_text(head_text)
            assert_no_sensitive_leakage(redacted_head, context=rel_path)
            lower_body = body_bytes.lower()
            for marker in _BINARY_FORBIDDEN_MARKERS:
                if marker in lower_body:
                    raise RedactionLeakageError(
                        f"sensitive marker leakage in binary file {rel_path}: "
                        f"{marker.decode('ascii', errors='ignore')}"
                    ) from None
            out_bytes = redacted_head.encode("utf-8") + sep_bytes + body_bytes
        else:
            lower_blob = data.lower()
            for marker in _BINARY_FORBIDDEN_MARKERS:
                if marker in lower_blob:
                    raise RedactionLeakageError(
                        f"sensitive marker leakage in binary file {rel_path}: "
                        f"{marker.decode('ascii', errors='ignore')}"
                    ) from None
            out_bytes = data
    else:
        redacted_text = redact_delivery_text(text)
        assert_no_sensitive_leakage(redacted_text, context=rel_path)
        out_bytes = redacted_text.encode("utf-8")
    return out_bytes


def _submission_documents(markdown, attachments):
    """Split the rendered document, using only the supplied static attachment index."""
    sections = report_sections(markdown)
    for section in sections:
        number = section["number"]
        if number is None:
            continue
        root = f"reports/{number:02d}/"
        yield root + "report.md", (sections[0]["markdown"] + section["markdown"]).encode("utf-8")
        for entry, data in attachments:
            if entry.get("category") == "artifact" and number in entry.get("submissions", []):
                yield root + entry["path"], data


def _bounded_submission_documents(markdown, attachments):
    """Derived conveniences are optional. Never reject a valid source archive for their size."""
    documents = []
    total = 0
    for path, data in _submission_documents(markdown, attachments):
        total += len(data)
        if len(documents) >= storage.MAX_FROZEN_FILES or total > storage.MAX_FROZEN_TOTAL_BYTES:
            return None
        documents.append((path, data))
    return documents


def export_saved_bundle(project_id, saved, *, namespace="default", data_dir=None):
    """Default delivery for a selected revision, including pre-manifest reports."""
    revision = saved["revision"]
    if "frozen_manifest_sha256" in saved or "frozen_file_count" in saved:
        return export_frozen_bundle(
            project_id, revision=revision, namespace=namespace, data_dir=data_dir
        )
    run_id = f"{project_id}/report/{revision}"
    project = storage._directory(project_id, namespace, data_dir)
    with storage._lock(project):
        saved = storage._read_snapshot(project, project_id, namespace, revision)
        snapshot = project / revision
        frozen = storage._snapshot_has_bundle(snapshot, saved)
        if not frozen:
            # Old snapshots have no recoverable historical traffic index. Only use
            # this generation's own immutable documents, never later uploads.
            _, path = _directory(project_id, run_id, namespace, data_dir)
            cutoff = datetime.fromisoformat(saved["saved_at"])
            files = [
                (meta, data) for meta, data in _items(path, project_id, run_id, namespace)
                if datetime.fromisoformat(meta["saved_at"]) <= cutoff
            ]
    if frozen:
        return export_frozen_bundle(
            project_id, revision=revision, namespace=namespace, data_dir=data_dir
        )
    items = storage._normalize_bundle_inputs(files, ())
    manifest = {
        "project_id": project_id,
        "report_revision": revision,
        "report_sha256": saved["sha256"],
        "outcome_version": saved.get("outcome_version"),
        "files": storage._manifest_entries(items),
    }
    documents = [(entry, item[2]) for entry, item in zip(manifest["files"], items, strict=True)]
    return _render_bundle(saved, manifest, None, documents, DELIVERY_MODE_EXTERNAL)


def export_frozen_bundle(
    project_id: str,
    *,
    revision: str | None = None,
    delivery_mode: str = DELIVERY_MODE_EXTERNAL,
    namespace: str = "default",
    root=None,
    data_dir=None,
) -> bytes:
    """Export a hash-verified ZIP bundle strictly from a revision's immutable frozen snapshot.

    Never falls back to live traffic or live attachments. Any missing, corrupt,
    or tampered file or manifest raises ``ManifestIntegrityError`` explicitly.

    Supported ``delivery_mode`` values:
      - ``"external_delivery"`` (default): applies strict redaction across
        ``report.md`` and exported text evidence and asserts zero sensitive
        marker leakage before returning ZIP bytes.
      - ``"internal_audit"``: exports verbatim verified evidence and manifest.
    """
    if delivery_mode not in VALID_DELIVERY_MODES:
        raise ValueError(
            f"unsupported delivery_mode {delivery_mode!r}; "
            f"expected one of {sorted(VALID_DELIVERY_MODES)}"
        )

    saved, frozen_manifest, frozen_manifest_raw, verified_files = (
        storage.verify_frozen_manifest(
            project_id,
            revision=revision,
            namespace=namespace,
            root=root,
            data_dir=data_dir,
        )
    )
    return _render_bundle(saved, frozen_manifest, frozen_manifest_raw, verified_files, delivery_mode)


def _render_bundle(saved, frozen_manifest, frozen_manifest_raw, verified_files, delivery_mode):
    legacy = frozen_manifest_raw is None
    source_manifest_sha256 = (
        None if legacy else hashlib.sha256(frozen_manifest_raw).hexdigest()
    )
    zip_dt = _zip_datetime(frozen_manifest.get("frozen_at") or saved.get("saved_at"))

    if delivery_mode == DELIVERY_MODE_INTERNAL:
        exported_markdown = saved["markdown"]
        exported_files = list(verified_files)
        export_manifest = {
            **frozen_manifest,
            "files": list(frozen_manifest["files"]),
            "delivery_mode": DELIVERY_MODE_INTERNAL,
            "redacted": False,
            "source_manifest_sha256": source_manifest_sha256,
        }
        readme_text = (
            "# 内部审计报告归档包\n\n"
            f"- 交付模式：internal_audit（未脱敏，仅供内部审计）\n"
            f"- 报告修订号：{frozen_manifest['report_revision']}\n"
            f"- 结果快照版本：{frozen_manifest.get('outcome_version')}\n"
            "- 所有文件均从该修订号的不可变 frozen_bundle 中读取并通过 SHA-256 校验。\n"
        )
    else:
        exported_markdown = redact_delivery_text(saved["markdown"])
        assert_no_sensitive_leakage(exported_markdown, context="report.md")

        exported_files = []
        exported_manifest_files = []
        for entry, data in verified_files:
            rel_path = entry["path"]
            if rel_path.lower().endswith(_TEXT_EXTENSIONS):
                out_bytes = _external_text_attachment(rel_path, data)
            else:
                out_bytes = _external_evidence(rel_path, data)
            exported_files.append((entry, out_bytes))
            exported_entry = {
                "path": rel_path,
                "category": entry.get("category"),
                "bytes": len(out_bytes),
                "sha256": hashlib.sha256(out_bytes).hexdigest(),
                "source_sha256": entry["sha256"],
                "redacted": out_bytes != data,
            }
            if "source" in entry and isinstance(entry["source"], str):
                sanitized_source = redact_delivery_text(entry["source"])
                assert_no_sensitive_leakage(sanitized_source, context=f"manifest:{rel_path}")
                exported_entry["source"] = sanitized_source
            for keep_key in ("submissions", "poc", "saved_at"):
                if keep_key in entry:
                    exported_entry[keep_key] = entry[keep_key]
            exported_manifest_files.append(exported_entry)

        export_manifest = {
            "schema_version": frozen_manifest.get("schema_version", 1),
            "project_id": saved["project_id"],
            "report_revision": frozen_manifest["report_revision"],
            "report_sha256": hashlib.sha256(exported_markdown.encode("utf-8")).hexdigest(),
            "source_report_sha256": frozen_manifest["report_sha256"],
            "source_manifest_sha256": source_manifest_sha256,
            "outcome_version": frozen_manifest.get("outcome_version"),
            "frozen_at": frozen_manifest.get("frozen_at"),
            "delivery_mode": DELIVERY_MODE_EXTERNAL,
            "redacted": True,
            "files": exported_manifest_files,
        }
        readme_text = (
            "# 外部交付报告归档包\n\n"
            f"- 交付模式：external_delivery（已执行严格脱敏与零泄露校验）\n"
            f"- 报告修订号：{frozen_manifest['report_revision']}\n"
            f"- 结果快照版本：{frozen_manifest.get('outcome_version')}\n"
            "- 所有文件均从该修订号的不可变 frozen_bundle 中校验后导出，不受后续在线流量变更影响。\n"
        )

    if legacy:
        export_manifest["legacy"] = True
        readme_text = (
            "# 历史报告归档包\n\n"
            f"- 报告修订号：{saved['revision']}\n"
            "- 此旧版报告没有冻结清单。仅包含脱敏正文及该版本保存前归档的同代附件。\n"
            "- 不含在线流量或后续补充的文件。\n"
        )
    if (saved.get("report_profile") or {}).get("format") == "src":
        # The public copies must be derived from the already-redacted bytes.
        # Keep the source manifest unchanged for internal audit.
        documents = _bounded_submission_documents(exported_markdown, exported_files)
        if documents is None:
            documents = _bounded_submission_documents(exported_markdown, ())
            if documents is None:
                export_manifest["submission_layout"] = "full_report"
                readme_text += "- 分卷副本超出归档上限，请在 report.md 中按提交编号查看正文。\n"
                documents = []
            else:
                export_manifest["submission_layout"] = "shared_attachments"
                readme_text += "- reports/ 按提交编号保存各分卷。为避免大量重复副本，附件仅在根目录归档一次。\n"
            readme_text += "- 请按 manifest.json 中各附件的 submissions 编号和 path 查找对应文件。\n"
        elif documents:
            readme_text += "- reports/ 按提交编号保存各分卷及对应附件，待补材料保留在完整报告中。\n"
        paths = {entry["path"] for entry, _ in exported_files}
        for path, data in documents:
            if path in paths:
                raise ManifestIntegrityError("duplicate report section path")
            paths.add(path)
            entry = {
                "path": path,
                "category": "submission",
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            export_manifest["files"].append(entry)
            exported_files.append((entry, data))

    manifest_text = json.dumps(export_manifest, ensure_ascii=False, indent=2, sort_keys=True)
    if delivery_mode == DELIVERY_MODE_EXTERNAL:
        assert_no_sensitive_leakage(manifest_text, context="manifest.json")
    manifest_bytes = manifest_text.encode("utf-8")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        _write_deterministic_zip_entry(
            archive, "report.md", exported_markdown.encode("utf-8"), zip_dt
        )
        for entry, out_bytes in exported_files:
            _write_deterministic_zip_entry(archive, entry["path"], out_bytes, zip_dt)
        _write_deterministic_zip_entry(archive, "manifest.json", manifest_bytes, zip_dt)
        if delivery_mode == DELIVERY_MODE_INTERNAL:
            _write_deterministic_zip_entry(
                archive, "bundle_manifest.json", frozen_manifest_raw, zip_dt
            )
        _write_deterministic_zip_entry(
            archive, "README.md", readme_text.encode("utf-8"), zip_dt
        )
    return output.getvalue()


__all__ = [
    "DELIVERY_MODE_EXTERNAL",
    "DELIVERY_MODE_INTERNAL",
    "MAX_FILES",
    "MAX_FILE_BYTES",
    "MAX_TOTAL_BYTES",
    "ManifestIntegrityError",
    "RedactionLeakageError",
    "VALID_DELIVERY_MODES",
    "assert_no_sensitive_leakage",
    "export_frozen_bundle",
    "export_saved_bundle",
    "freeze_report_manifest",
    "list_artifacts",
    "load_report_revision",
    "read_artifact",
    "redact_delivery_text",
    "report_bundle",
    "save_artifact",
]


def _directory(project_id, run_id, namespace, data_dir):
    project, draft = storage._draft_directory(project_id, run_id, namespace, data_dir)
    path = project / "artifacts" / draft.name
    if (project / "artifacts").is_symlink() or path.is_symlink():
        raise ValueError("invalid attachment path")
    return project, path


def _name(name):
    if (not isinstance(name, str) or not name.strip() or len(name) > 160
            or name in {".", ".."} or name.rstrip(" .") != name
            or any(ord(c) < 32 or c in '<>:"/\\|?*' for c in name)):
        raise ValueError("attachment name must be a filename without directories")
    return hashlib.sha256(name.encode()).hexdigest()


def _read(path, key, project_id, run_id, namespace):
    folder = path / key
    content, meta = folder / "content", folder / "metadata.json"
    if (folder.is_symlink() or content.is_symlink() or meta.is_symlink()
            or meta.stat().st_size > 65536 or content.stat().st_size > MAX_FILE_BYTES):
        raise storage.CorruptReport("invalid report attachment")
    item = json.loads(meta.read_text(encoding="utf-8"))
    body = content.read_bytes()
    if (item["project_id"] != project_id or item["run_id"] != run_id or item["namespace"] != namespace
            or _name(item["name"]) != key or item["bytes"] != len(body)
            or item["sha256"] != hashlib.sha256(body).hexdigest()):
        raise storage.CorruptReport("report attachment checksum or owner mismatch")
    return item, body


def _items(path, project_id, run_id, namespace):
    if not path.exists():
        return []
    return [_read(path, p.name, project_id, run_id, namespace)
            for p in sorted(path.iterdir()) if re.fullmatch(r"[a-f0-9]{64}", p.name)]


def list_artifacts(project_id, run_id, *, namespace="default", data_dir=None):
    project, path = _directory(project_id, run_id, namespace, data_dir)
    if not path.exists():
        return []
    with storage._lock(project):
        return [meta for meta, _ in _items(path, project_id, run_id, namespace)]


def read_artifact(project_id, run_id, name, *, namespace="default", data_dir=None):
    project, path = _directory(project_id, run_id, namespace, data_dir)
    key = _name(name)
    if not (path / key).exists():
        raise LookupError("report attachment does not exist")
    with storage._lock(project):
        return _read(path, key, project_id, run_id, namespace)


def save_artifact(project_id, run_id, name, content, *, source="", submissions=(), poc=False, namespace="default", data_dir=None):
    key = _name(name)
    if not isinstance(content, bytes) or not content or len(content) > MAX_FILE_BYTES:
        raise ValueError("attachment must contain 1 byte to 4 MiB")
    if len(source) > 4096:
        raise ValueError("attachment source is too long")
    if any(type(number) is not int or number < 1 for number in submissions):
        raise ValueError("attachment submissions must be positive integers")
    submissions = sorted(set(submissions))
    project, path = _directory(project_id, run_id, namespace, data_dir)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with storage._lock(project, write=True):
        if (path / key).exists():
            item, previous = _read(path, key, project_id, run_id, namespace)
            if previous != content:
                raise ValueError("attachment name already has different content; use a new filename")
            if item.get("submissions", []) != submissions or item.get("poc", False) != poc:
                raise ValueError("attachment already belongs to different submissions; use a new filename")
            return item
        previous = _items(path, project_id, run_id, namespace)
        if len(previous) >= MAX_FILES or sum(m["bytes"] for m, _ in previous) + len(content) > MAX_TOTAL_BYTES:
            raise ValueError("report attachment limit exceeded (64 files / 24 MiB)")
        item = {"project_id": project_id, "run_id": run_id, "namespace": namespace,
                "name": name, "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest(),
                "source": source, "submissions": submissions, "poc": poc,
                "saved_at": datetime.now(timezone.utc).isoformat()}
        with storage._staging(path) as staging:
            pending = staging / key
            pending.mkdir(mode=0o700)
            storage._write(pending / "content", content)
            storage._write(pending / "metadata.json", json.dumps(item, ensure_ascii=False).encode())
            storage._sync(pending)
            os.rename(pending, path / key)
            storage._sync(path)
        return item


def report_bundle(project_id, saved, *, namespace="default", data_dir=None, evidence=()):
    """``evidence``: (path, bytes) pairs of hash-verified Finding traffic snapshots."""
    run_id = f"{project_id}/report/{saved['revision']}"
    project, path = _directory(project_id, run_id, namespace, data_dir)
    with storage._lock(project):
        files = _items(path, project_id, run_id, namespace)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        markdown = saved["markdown"]
        archive.writestr("report.md", markdown.encode("utf-8"))
        if (saved.get("report_profile") or {}).get("format") == "src":
            attachments = [
                ({**meta, "category": "artifact", "path": "poc/" + meta["name"]}, content)
                for meta, content in files
            ]
            for name, content in _submission_documents(markdown, attachments):
                archive.writestr(name, content)
        for meta, content in files:
            archive.writestr("poc/" + meta["name"], content)
        for name, content in evidence:
            archive.writestr(name, content)
        manifest = {"project_id": project_id, "report_revision": saved["revision"],
                    "report_sha256": saved["sha256"], "artifacts": [m for m, _ in files],
                    "traffic_evidence": [name for name, _ in evidence]}
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode())
        archive.writestr("README.md", ("# 报告与 PoC 附件\n\nreport.md 为完整报告；reports/ 按提交编号分别保存正文及对应 poc/；根目录 poc/ 保存全部附件。"
                          "manifest.json 记录文件来源与 SHA256。evidence/<Finding 编号>/<序号>/ 保存 Finding 引用的录制请求与响应原文。"
                          "下载不执行脚本，也不向 SRC 提交。\n\n"
                          + ("本报告尚未归档 PoC 文件，附件缺口以正文为准。\n" if not files else "")).encode())
    return output.getvalue()
