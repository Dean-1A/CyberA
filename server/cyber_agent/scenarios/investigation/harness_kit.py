"""Project Harness Kit for reusable signing, codec, and gateway-hook scripts (P2-C2).

Backed by the ``investigation_harnesses`` table and persistent per-project
storage under ``<data_dir>/harnesses/<project_id>/<name>/v<version>/<filename>``.
Every registered harness undergoes a mandatory baseline self-test assertion
before becoming active for downstream Steps, verifies SHA-256 integrity on load,
and scrubs sensitive credential values from metadata and self-test records.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import inspect
import json
import math
import os
import re
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import Field, ValidationError
from sqlalchemy import event, func, insert, select
from sqlalchemy.engine import Connection
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, ResourceMissing, StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import capability_flags
from cyber_agent.scenarios.investigation.models import StrictModel

HARNESS_KINDS: tuple[str, ...] = ("signing", "codec", "gateway_hook", "helper")
HarnessKind = Literal["signing", "codec", "gateway_hook", "helper"]

MAX_SCRIPT_BYTES = 512 * 1024
ENTRYPOINT_CANDIDATES: tuple[str, ...] = (
    "sign_request",
    "transform_request",
    "encode_request",
    "apply",
    "hook",
    "handle_request",
    "run",
)

_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

_SENSITIVE_KEY_TOKENS = frozenset(
    {
        "cookie",
        "cookies",
        "set-cookie",
        "set_cookie",
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "api-key",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "credential",
        "credentials",
        "private_key",
        "private-key",
        "bearer",
    }
)

_BEARER_VALUE_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_JWT_VALUE_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_INLINE_COOKIE_RE = re.compile(r"(?i)\b(Cookie|Set-Cookie)\s*:\s*[^\r\n]+")


def default_data_dir() -> Path:
    return Path(os.getenv("CYBER_AGENT_DATA_DIR", "datas"))


def harnesses_root(data_dir: str | Path | None = None) -> Path:
    base = Path(data_dir) if data_dir is not None else default_data_dir()
    return base / "harnesses"


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower()
    if normalized in _SENSITIVE_KEY_TOKENS:
        return True
    parts = [p for p in re.split(r"[^a-z0-9]+", normalized) if p]
    if any(
        p
        in {
            "cookie",
            "cookies",
            "authorization",
            "password",
            "passwd",
            "pwd",
            "secret",
            "apikey",
            "credential",
            "credentials",
            "bearer",
            "sessionid",
        }
        for p in parts
    ):
        return True
    if normalized.endswith(("_token", "-token", "_key", "-key", "_secret", "-secret")):
        # Allow non-secret metadata keys like "signature_header" or "hash_algorithm"
        # while redacting auth/access/api/signing token/key fields.
        if any(
            prefix in normalized
            for prefix in (
                "auth",
                "access",
                "refresh",
                "api",
                "session",
                "private",
                "signing",
                "hmac",
                "csrf",
                "xsrf",
                "id_token",
                "bearer",
                "jwt",
                "secret",
            )
        ):
            return True
    return False


def _scrub_string(value: str) -> str:
    cleaned = _BEARER_VALUE_RE.sub(r"\1 <redacted>", value)
    cleaned = _JWT_VALUE_RE.sub("<redacted:jwt>", cleaned)
    cleaned = _INLINE_COOKIE_RE.sub(r"\1: <redacted>", cleaned)
    return cleaned


def scrub_sensitive_data(value: Any) -> Any:
    """Recursively redact sensitive credential keys and token-like string values."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                out[key_str] = "<redacted>"
            else:
                out[key_str] = scrub_sensitive_data(v)
        return out
    if isinstance(value, list):
        return [scrub_sensitive_data(item) for item in value]
    if isinstance(value, tuple):
        return [scrub_sensitive_data(item) for item in value]
    if isinstance(value, str):
        return _scrub_string(value)
    return value


def _validate_project_id(project_id: str) -> str:
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
        raise InvalidInput(f"invalid project_id: {project_id!r}")
    return project_id


def _validate_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not _SAFE_NAME_RE.fullmatch(name)
        or ".." in name
        or "/" in name
        or "\\" in name
    ):
        raise InvalidInput(f"invalid harness name: {name!r}")
    return name


def _validate_filename(filename: str) -> str:
    if (
        not isinstance(filename, str)
        or not _SAFE_FILENAME_RE.fullmatch(filename)
        or ".." in filename
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
    ):
        raise InvalidInput(f"unsafe harness filename: {filename!r}")
    return filename


def _validate_harness_kind(harness_kind: str) -> str:
    if harness_kind not in HARNESS_KINDS:
        raise InvalidInput(
            f"invalid harness_kind {harness_kind!r}; expected one of {HARNESS_KINDS}"
        )
    return harness_kind


def _assert_no_symlinks(root_dir: Path, target_path: Path, *, on_error=InvalidInput) -> None:
    """Ensure neither the target nor any intermediate directory beneath root_dir is a symlink."""
    if root_dir.exists() and root_dir.is_symlink():
        raise on_error("harnesses storage root must not be a symlink")
    try:
        rel = target_path.relative_to(root_dir)
    except ValueError:
        raise on_error("harness path escapes storage root") from None
    cursor = root_dir
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise on_error(f"symlink rejected in harness path: {part}")


def _assert_contained(root_dir: Path, target_path: Path, *, on_error=InvalidInput) -> None:
    resolved_root = root_dir.resolve()
    resolved_target = target_path.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise on_error("harness path escapes storage root")


def _load_python_namespace(script_text: str, filename: str) -> dict[str, Any]:
    try:
        code = compile(script_text, filename, "exec")
    except SyntaxError as exc:
        raise InvalidInput(f"harness script syntax error: {exc}") from None
    ns: dict[str, Any] = {"__name__": "cyber_agent_harness", "__file__": filename}
    try:
        exec(code, ns, ns)  # noqa: S102 - executing registered project harness in isolated namespace
    except Exception as exc:
        raise InvalidInput(f"harness script load error: {exc}") from None
    return ns


def _resolve_python_entrypoint(
    script_text: str,
    filename: str = "harness.py",
    entrypoint: str | None = None,
) -> Callable[[dict[str, Any]], dict[str, Any]] | None:
    ns = _load_python_namespace(script_text, filename)
    if entrypoint:
        fn = ns.get(entrypoint)
        if not callable(fn):
            raise InvalidInput(f"harness entrypoint {entrypoint!r} not found or not callable")
        return fn
    for candidate in ENTRYPOINT_CANDIDATES:
        fn = ns.get(candidate)
        if callable(fn):
            return fn
    return None


def _normalize_request_dict(request_dict: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(request_dict, dict):
        raise InvalidInput("request_dict must be a dict")
    req = copy.deepcopy(request_dict)
    method = str(req.get("method") or "GET").strip().upper()
    url = str(req.get("url") or "").strip()
    if not url:
        raise InvalidInput("request_dict must include a non-empty 'url'")
    headers = req.get("headers")
    if headers is None:
        headers = {}
    if not isinstance(headers, dict):
        raise InvalidInput("request_dict['headers'] must be a dict")
    req["method"] = method
    req["url"] = url
    req["headers"] = {str(k): str(v) for k, v in headers.items()}
    req.setdefault("body", "")
    return req


def apply_signing_harness(
    harness_callable_or_spec: Callable[[dict[str, Any]], dict[str, Any]] | dict[str, Any],
    request_dict: dict[str, Any],
) -> dict[str, Any]:
    """Deterministically apply a registered signing/codec harness to a request dict.

    Accepts either a Python callable ``fn(request_dict) -> transformed_request_dict``
    or a harness spec dict (such as returned by :func:`load_harness_script`).
    Never mutates the caller's ``request_dict``.
    """
    prepared = _normalize_request_dict(request_dict)

    if callable(harness_callable_or_spec):
        fn = harness_callable_or_spec
    elif isinstance(harness_callable_or_spec, dict):
        status = harness_callable_or_spec.get("self_test_status")
        if status is not None and status != "passed":
            raise StateConflict(
                f"cannot apply harness with self_test_status={status!r}; must be 'passed'"
            )
        if callable(harness_callable_or_spec.get("callable")):
            fn = harness_callable_or_spec["callable"]
        else:
            content = harness_callable_or_spec.get("content")
            script_path = harness_callable_or_spec.get("script_path")
            expected_sha = harness_callable_or_spec.get("script_sha256")
            filename = (
                Path(script_path).name if script_path else "harness.py"
            )
            if content is None and script_path:
                path_obj = Path(script_path)
                if path_obj.is_symlink() or not path_obj.is_file():
                    raise ResourceMissing("harness script missing on disk")
                raw_bytes = path_obj.read_bytes()
                if expected_sha and not hmac.compare_digest(
                    hashlib.sha256(raw_bytes).hexdigest(), str(expected_sha)
                ):
                    raise StateConflict("harness script integrity check failed: sha256 mismatch")
                content = raw_bytes.decode("utf-8")
            if not isinstance(content, str) or not content.strip():
                raise InvalidInput("harness spec missing callable or script content")
            entrypoint = harness_callable_or_spec.get("entrypoint")
            fn = _resolve_python_entrypoint(content, filename=filename, entrypoint=entrypoint)
            if fn is None:
                raise InvalidInput(
                    "harness script defines no recognized entrypoint callable "
                    f"({', '.join(ENTRYPOINT_CANDIDATES)})"
                )
    else:
        raise InvalidInput("harness_callable_or_spec must be a callable or harness spec dict")

    try:
        transformed = fn(copy.deepcopy(prepared))
    except Exception as exc:
        raise InvalidInput(f"harness execution failed: {exc}") from None

    if not isinstance(transformed, dict):
        raise InvalidInput("harness callable must return a request dict")
    return _normalize_request_dict(transformed)


def run_self_test(
    script_content: str | bytes,
    *,
    harness_kind: str,
    filename: str = "harness.py",
    baseline_request: dict[str, Any] | None = None,
    self_test_fn: Callable[..., Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Execute mandatory baseline self-test assertion on a harness script.

    Returns ``(status, scrubbed_report_dict)`` where ``status`` is
    ``"passed"`` or ``"failed"``.
    """
    _validate_harness_kind(harness_kind)
    script_text = (
        script_content.decode("utf-8")
        if isinstance(script_content, bytes)
        else str(script_content)
    )
    baseline = copy.deepcopy(
        baseline_request
        if baseline_request is not None
        else {
            "method": "POST",
            "url": "https://baseline.invalid/api/health",
            "headers": {"Content-Type": "application/json"},
            "body": '{"ping":true}',
        }
    )
    checked_at = utc_now().isoformat()
    is_python = filename.lower().endswith(".py")
    transformed = copy.deepcopy(baseline)
    entrypoint_name: str | None = None

    if is_python:
        try:
            ns = _load_python_namespace(script_text, filename)
        except InvalidInput as exc:
            return (
                "failed",
                scrub_sensitive_data(
                    {
                        "status": "failed",
                        "mode": "callback" if self_test_fn else "dry_run",
                        "checked_at": checked_at,
                        "error": str(exc),
                    }
                ),
            )
        fn = None
        for candidate in ENTRYPOINT_CANDIDATES:
            if callable(ns.get(candidate)):
                fn = ns[candidate]
                entrypoint_name = candidate
                break

        if harness_kind in ("signing", "codec", "gateway_hook"):
            if fn is None:
                return (
                    "failed",
                    scrub_sensitive_data(
                        {
                            "status": "failed",
                            "mode": "callback" if self_test_fn else "dry_run",
                            "checked_at": checked_at,
                            "error": (
                                f"{harness_kind} harness must define a callable entrypoint "
                                f"({', '.join(ENTRYPOINT_CANDIDATES)})"
                            ),
                        }
                    ),
                )
            try:
                transformed = apply_signing_harness(fn, baseline)
            except Exception as exc:
                return (
                    "failed",
                    scrub_sensitive_data(
                        {
                            "status": "failed",
                            "mode": "callback" if self_test_fn else "dry_run",
                            "checked_at": checked_at,
                            "entrypoint": entrypoint_name,
                            "error": str(exc),
                        }
                    ),
                )
        elif fn is not None:
            try:
                transformed = apply_signing_harness(fn, baseline)
            except Exception as exc:
                return (
                    "failed",
                    scrub_sensitive_data(
                        {
                            "status": "failed",
                            "mode": "callback" if self_test_fn else "dry_run",
                            "checked_at": checked_at,
                            "entrypoint": entrypoint_name,
                            "error": str(exc),
                        }
                    ),
                )
        else:
            defined_callables = [
                k for k, v in ns.items() if not k.startswith("_") and callable(v)
            ]
            if not defined_callables and self_test_fn is None:
                return (
                    "failed",
                    scrub_sensitive_data(
                        {
                            "status": "failed",
                            "mode": "dry_run",
                            "checked_at": checked_at,
                            "error": "helper harness defines no callable symbols",
                        }
                    ),
                )

    # Custom baseline checker callback (e.g. reproducing a live/mocked 2xx response).
    if self_test_fn is not None:
        try:
            sig = inspect.signature(self_test_fn)
            positional = [
                p
                for p in sig.parameters.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            has_varargs = any(
                p.kind == inspect.Parameter.VAR_POSITIONAL
                for p in sig.parameters.values()
            )
            if len(positional) == 0 and not has_varargs:
                cb_result = self_test_fn()
            elif len(positional) == 1 and not has_varargs:
                cb_result = self_test_fn(copy.deepcopy(transformed))
            else:
                cb_result = self_test_fn(copy.deepcopy(transformed), script_text)
        except Exception as exc:
            return (
                "failed",
                scrub_sensitive_data(
                    {
                        "status": "failed",
                        "mode": "callback",
                        "checked_at": checked_at,
                        "entrypoint": entrypoint_name,
                        "error": f"self_test_fn raised: {exc}",
                    }
                ),
            )

        passed = False
        details: dict[str, Any] = {}
        if isinstance(cb_result, bool):
            passed = cb_result
        elif isinstance(cb_result, int):
            passed = 200 <= cb_result < 300
            details["status_code"] = cb_result
        elif isinstance(cb_result, dict):
            details = copy.deepcopy(cb_result)
            code = cb_result.get("status_code", cb_result.get("status"))
            has_code = isinstance(code, int)
            code_ok = (200 <= code < 300) if has_code else True
            if "passed" in cb_result or "ok" in cb_result:
                flag = bool(cb_result.get("passed", cb_result.get("ok")))
                passed = flag and code_ok
            elif has_code:
                passed = code_ok
            else:
                passed = False
        else:
            passed = False

        status = "passed" if passed else "failed"
        report = {
            "status": status,
            "mode": "callback",
            "checked_at": checked_at,
            "entrypoint": entrypoint_name,
            "transformed_header_names": sorted((transformed.get("headers") or {}).keys()),
            "checker_result": details,
        }
        return status, scrub_sensitive_data(report)

    # Deterministic dry-run assertion when no external callback is provided.
    baseline_norm = _normalize_request_dict(baseline)
    transformed_headers = transformed.get("headers") or {}
    added_or_changed_headers = sorted(
        k
        for k, v in transformed_headers.items()
        if baseline_norm["headers"].get(k) != v
    )
    mutated = (
        bool(added_or_changed_headers)
        or transformed.get("url") != baseline_norm["url"]
        or transformed.get("body") != baseline_norm["body"]
        or transformed.get("method") != baseline_norm["method"]
    )
    if harness_kind == "signing" and is_python and not mutated:
        return (
            "failed",
            scrub_sensitive_data(
                {
                    "status": "failed",
                    "mode": "dry_run",
                    "checked_at": checked_at,
                    "entrypoint": entrypoint_name,
                    "error": "signing harness did not transform baseline request",
                }
            ),
        )

    return (
        "passed",
        scrub_sensitive_data(
            {
                "status": "passed",
                "mode": "dry_run",
                "checked_at": checked_at,
                "entrypoint": entrypoint_name,
                "transformed_header_names": sorted(transformed_headers.keys()),
                "added_or_changed_headers": added_or_changed_headers,
                "request_mutated": mutated,
            }
        ),
    )


def _is_missing_schema_error(exc: BaseException) -> bool:
    if not isinstance(exc, (OperationalError, ProgrammingError)):
        return False
    orig = getattr(exc, "orig", None)
    args = getattr(orig, "args", ()) if orig is not None else ()
    if args and isinstance(args[0], int):
        return args[0] in (1146, 1054)
    msg = str(orig if orig is not None else exc).lower()
    return "no such table" in msg or "no such column" in msg


def _lock_project_row(conn, project_id: str) -> None:
    """Lock the shared project row before computing MAX(version) + 1."""
    from cyber_agent.scenarios.investigation import repository as repo

    try:
        repo.scope(conn, project_id, lock=True)
        return
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise
    try:
        conn.execute(
            select(t.investigation_projects.c.project_id)
            .where(t.investigation_projects.c.project_id == project_id)
            .with_for_update()
        ).first()
    except (OperationalError, ProgrammingError) as exc:
        if not _is_missing_schema_error(exc):
            raise


def _parse_json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return {}
    return value if isinstance(value, dict) else {}


def _validate_source_fact_id(source_fact_id: str | None) -> str | None:
    if source_fact_id is None:
        return None
    if not isinstance(source_fact_id, str):
        raise InvalidInput("source_fact_id must be a non-empty ASCII string (<= 128 chars)")
    cleaned = source_fact_id.strip()
    if (
        not cleaned
        or len(cleaned) > 128
        or not cleaned.isascii()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise InvalidInput("source_fact_id must be a non-empty printable ASCII string (<= 128 chars)")
    return cleaned


def _reject_non_finite_floats(value: Any, *, field: str = "metadata") -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise InvalidInput(f"{field} must not contain NaN or Infinity floats")
    if isinstance(value, dict):
        for k, v in value.items():
            _reject_non_finite_floats(k, field=field)
            _reject_non_finite_floats(v, field=field)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_non_finite_floats(item, field=field)


def _check_harness_capability(conn, project_id: str, flags: dict[str, bool | str] | None) -> None:
    effective: dict[str, Any] | None = flags
    if effective is None:
        try:
            row = conn.execute(
                select(t.investigation_projects.c.capability_flags_json).where(
                    t.investigation_projects.c.project_id == project_id
                )
            ).scalar_one_or_none()
            if isinstance(row, (str, bytes)):
                try:
                    row = json.loads(row)
                except (TypeError, ValueError):
                    row = None
            effective = row if isinstance(row, dict) else None
        except (OperationalError, ProgrammingError) as exc:
            if not _is_missing_schema_error(exc):
                raise
            effective = None
    if not capability_flags.is_enabled(effective, "harness_kit"):
        raise StateConflict("harness_kit capability is disabled for this project")


def _stage_script_file(root_dir: Path, dest_path: Path, data: bytes) -> Path:
    """Write script bytes to a unique staged temp file without touching dest_path."""
    _assert_no_symlinks(root_dir, dest_path, on_error=InvalidInput)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    _assert_no_symlinks(root_dir, dest_path, on_error=InvalidInput)
    _assert_contained(root_dir, dest_path, on_error=InvalidInput)
    tmp_path = dest_path.with_name(f".{dest_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    try:
        tmp_path.write_bytes(data)
        os.chmod(tmp_path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path


_PENDING_FILES_KEY = "_harness_kit_pending_files"


def _on_connection_rollback(conn: Connection) -> None:
    # Connection.info would try to reconnect after a disconnect, masking the
    # original database error with PendingRollbackError.
    pending = conn.get_execution_options()[_PENDING_FILES_KEY]
    while pending:
        dest_path, expected_sha256 = pending.pop()
        try:
            if dest_path.is_file() and not dest_path.is_symlink():
                if hmac.compare_digest(
                    hashlib.sha256(dest_path.read_bytes()).hexdigest(),
                    expected_sha256,
                ):
                    dest_path.unlink(missing_ok=True)
        except OSError:
            pass


def _on_connection_commit(conn: Connection) -> None:
    conn.get_execution_options()[_PENDING_FILES_KEY].clear()


def _register_rollback_cleanup(conn, dest_path: Path, expected_sha256: str) -> None:
    """Remove newly committed dest_path if the caller's DB transaction rolls back."""
    if not isinstance(conn, Connection):
        return
    pending = conn.get_execution_options().get(_PENDING_FILES_KEY)
    if pending is None:
        # Scope both the queue and listeners to this checkout, never to the
        # whole Engine or its pooled DBAPI connection.
        pending = []
        conn.execution_options(**{_PENDING_FILES_KEY: pending})
        event.listen(conn, "rollback", _on_connection_rollback)
        event.listen(conn, "commit", _on_connection_commit)
    pending.append((dest_path, expected_sha256))


def _row_to_dict(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "project_id": row["project_id"],
        "name": row["name"],
        "harness_kind": row["harness_kind"],
        "version": int(row["version"]),
        "source_fact_id": row["source_fact_id"],
        "script_path": row["script_path"],
        "script_sha256": row["script_sha256"],
        "self_test_status": row["self_test_status"],
        "self_test_json": _parse_json_dict(row["self_test_json"]),
        "metadata_json": _parse_json_dict(row["metadata_json"]),
        "created_at": row["created_at"].isoformat() if hasattr(row["created_at"], "isoformat") else row["created_at"],
        "updated_at": row["updated_at"].isoformat() if hasattr(row["updated_at"], "isoformat") else row["updated_at"],
    }


def register_harness(
    conn,
    project_id: str,
    *,
    name: str,
    harness_kind: str,
    script_content: str | bytes,
    filename: str = "harness.py",
    source_fact_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    self_test_fn: Callable[..., Any] | None = None,
    baseline_request: dict[str, Any] | None = None,
    data_dir: str | Path | None = None,
    flags: dict[str, bool | str] | None = None,
) -> dict[str, Any]:
    """Validate, persist, self-test, and register a versioned project harness."""
    _validate_project_id(project_id)
    _validate_name(name)
    _validate_harness_kind(harness_kind)
    _validate_filename(filename)
    clean_source_fact_id = _validate_source_fact_id(source_fact_id)
    if metadata is not None and not isinstance(metadata, dict):
        raise InvalidInput("metadata must be a dict or None")
    if metadata is not None:
        _reject_non_finite_floats(metadata, field="metadata")
    _check_harness_capability(conn, project_id, flags)

    if isinstance(script_content, bytes):
        content_bytes = script_content
        try:
            content_text = content_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise InvalidInput("harness script_content must be valid UTF-8") from None
    elif isinstance(script_content, str):
        content_text = script_content
        content_bytes = script_content.encode("utf-8")
    else:
        raise InvalidInput("script_content must be str or bytes")

    if not content_bytes or not content_text.strip():
        raise InvalidInput("script_content must be non-empty")
    if len(content_bytes) > MAX_SCRIPT_BYTES:
        raise InvalidInput(f"script_content exceeds {MAX_SCRIPT_BYTES} bytes limit")

    self_test_status, self_test_report = run_self_test(
        content_text,
        harness_kind=harness_kind,
        filename=filename,
        baseline_request=baseline_request,
        self_test_fn=self_test_fn,
    )
    scrubbed_metadata = scrub_sensitive_data(metadata) if isinstance(metadata, dict) else {}
    _reject_non_finite_floats(scrubbed_metadata, field="metadata")
    _reject_non_finite_floats(self_test_report, field="self_test_json")
    try:
        json.dumps(scrubbed_metadata, allow_nan=False)
        json.dumps(self_test_report, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise InvalidInput(f"harness JSON metadata is not valid JSON: {exc}") from None

    # Lock project row before reading MAX(version) + 1.
    _lock_project_row(conn, project_id)

    # Compute next monotonic version per (project_id, name).
    tbl = t.investigation_harnesses
    max_version = conn.execute(
        select(func.max(tbl.c.version)).where(
            tbl.c.project_id == project_id,
            tbl.c.name == name,
        )
    ).scalar_one_or_none()
    next_version = int(max_version or 0) + 1

    root_dir = harnesses_root(data_dir)
    rel_path = f"{project_id}/{name}/v{next_version}/{filename}"
    dest_path = root_dir / project_id / name / f"v{next_version}" / filename
    script_sha256 = hashlib.sha256(content_bytes).hexdigest()

    # Stage to a unique temp file first; only move into dest_path AFTER DB INSERT succeeds
    # so a failed or raced transaction NEVER overwrites an already-committed version's file.
    tmp_path = _stage_script_file(root_dir, dest_path, content_bytes)

    harness_id = f"h_{uuid4().hex}"
    now = utc_now()
    try:
        conn.execute(
            insert(tbl).values(
                id=harness_id,
                project_id=project_id,
                name=name,
                harness_kind=harness_kind,
                version=next_version,
                source_fact_id=clean_source_fact_id,
                script_path=rel_path,
                script_sha256=script_sha256,
                self_test_status=self_test_status,
                self_test_json=self_test_report,
                metadata_json=scrubbed_metadata,
                created_at=now,
                updated_at=now,
            )
        )
        os.replace(tmp_path, dest_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    _register_rollback_cleanup(conn, dest_path, script_sha256)

    return {
        "id": harness_id,
        "project_id": project_id,
        "name": name,
        "harness_kind": harness_kind,
        "version": next_version,
        "source_fact_id": clean_source_fact_id,
        "script_path": rel_path,
        "absolute_path": str(dest_path),
        "script_sha256": script_sha256,
        "self_test_status": self_test_status,
        "self_test_json": self_test_report,
        "metadata_json": scrubbed_metadata,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
    }


def list_harnesses(
    conn,
    project_id: str,
    *,
    only_passed: bool = True,
    harness_kind: str | None = None,
) -> list[dict[str, Any]]:
    """Return the latest active version per harness name for a project."""
    _validate_project_id(project_id)
    tbl = t.investigation_harnesses
    stmt = select(tbl).where(tbl.c.project_id == project_id)
    if only_passed:
        stmt = stmt.where(tbl.c.self_test_status == "passed")
    if harness_kind is not None:
        _validate_harness_kind(harness_kind)
        stmt = stmt.where(tbl.c.harness_kind == harness_kind)
    stmt = stmt.order_by(tbl.c.name.asc(), tbl.c.version.desc())
    rows = conn.execute(stmt).mappings().all()

    latest_by_name: dict[str, dict[str, Any]] = {}
    for row in rows:
        hname = row["name"]
        if hname not in latest_by_name:
            latest_by_name[hname] = _row_to_dict(row)
    return list(latest_by_name.values())


def load_harness_script(
    conn,
    project_id: str,
    name: str,
    *,
    version: int | None = None,
    data_dir: str | Path | None = None,
    only_passed: bool = False,
) -> dict[str, Any]:
    """Load a registered harness script from disk after verifying SHA-256 integrity."""
    _validate_project_id(project_id)
    _validate_name(name)
    tbl = t.investigation_harnesses
    stmt = select(tbl).where(
        tbl.c.project_id == project_id,
        tbl.c.name == name,
    )
    if version is not None:
        stmt = stmt.where(tbl.c.version == int(version))
    if only_passed:
        stmt = stmt.where(tbl.c.self_test_status == "passed")
    stmt = stmt.order_by(tbl.c.version.desc()).limit(1)
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise ResourceMissing(f"harness {name!r} not found for project {project_id}")

    root_dir = harnesses_root(data_dir)
    project_root = root_dir / project_id
    stored_rel = str(row["script_path"] or "")
    if not stored_rel or stored_rel.startswith("/") or ".." in Path(stored_rel).parts:
        raise StateConflict("invalid stored harness script path")
    full_path = root_dir / stored_rel

    _assert_no_symlinks(root_dir, full_path, on_error=StateConflict)
    _assert_contained(project_root, full_path, on_error=StateConflict)
    if not full_path.is_file():
        raise ResourceMissing(f"harness script file missing on disk: {stored_rel}")

    data = full_path.read_bytes()
    actual_sha256 = hashlib.sha256(data).hexdigest()
    expected_sha256 = str(row["script_sha256"] or "")
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise StateConflict(
            f"harness script integrity check failed for {name}@v{row['version']}: sha256 mismatch"
        )

    return {
        **_row_to_dict(row),
        "script_path": str(full_path),
        "relative_path": stored_rel,
        "content": data.decode("utf-8"),
    }


# ---------------------------------------------------------------------------
# Live-tool Pydantic schemas, tool specs, and dispatcher handler helpers
# ---------------------------------------------------------------------------


class RegisterProjectHarnessInput(StrictModel):
    name: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
        description="Unique harness name within this project (e.g. api_hmac_signer).",
    )
    harness_kind: HarnessKind = Field(
        description="Harness category: signing, codec, gateway_hook, or helper.",
    )
    script_content: str = Field(
        min_length=1,
        max_length=MAX_SCRIPT_BYTES,
        description="Source code of the reusable harness script.",
    )
    filename: str = Field(
        default="harness.py",
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
        description="Safe basename for the stored script file (default harness.py).",
    )
    source_fact_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Optional Fact ID that documented the signing/codec mechanism.",
    )
    metadata: dict[str, Any] | None = Field(
        default=None,
        description="Non-secret metadata (sensitive keys are automatically scrubbed).",
    )
    baseline_request: dict[str, Any] | None = Field(
        default=None,
        description="Optional baseline HTTP request dict used during mandatory self-test.",
    )


class ListProjectHarnessesInput(StrictModel):
    only_passed: bool = Field(
        default=True,
        strict=True,
        description="Return only harnesses whose baseline self-test passed (default true).",
    )
    harness_kind: HarnessKind | None = Field(
        default=None,
        description="Optional filter by harness_kind.",
    )


HARNESS_TOOL_MODELS = {
    "register_project_harness": RegisterProjectHarnessInput,
    "list_project_harnesses": ListProjectHarnessesInput,
}

HARNESS_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "register_project_harness",
        "description": (
            "Register a versioned project harness script (signing, codec, gateway_hook, or helper). "
            "Runs mandatory baseline self-test before activating it for downstream steps."
        ),
        "input_schema": RegisterProjectHarnessInput.model_json_schema(),
    },
    {
        "name": "list_project_harnesses",
        "description": (
            "List active versioned harnesses registered for this project so downstream steps "
            "can reuse verified signing/codec logic without re-reversing."
        ),
        "input_schema": ListProjectHarnessesInput.model_json_schema(),
    },
]


def handle_harness_tool(
    conn,
    project_or_id: Any,
    tool_name_or_invocation: Any,
    arguments: dict[str, Any] | None = None,
    *,
    data_dir: str | Path | None = None,
    self_test_fn: Callable[..., Any] | None = None,
) -> dict[str, Any] | None:
    """Handle ``register_project_harness`` and ``list_project_harnesses`` live tool calls."""
    if arguments is None and hasattr(tool_name_or_invocation, "tool_name"):
        tool_name = tool_name_or_invocation.tool_name
        raw_args = tool_name_or_invocation.arguments
    else:
        tool_name = str(tool_name_or_invocation)
        raw_args = arguments or {}

    if tool_name not in HARNESS_TOOL_MODELS:
        return None

    project_id = (
        project_or_id.id if hasattr(project_or_id, "id") else str(project_or_id)
    )
    try:
        parsed = HARNESS_TOOL_MODELS[tool_name].model_validate(raw_args)
    except ValidationError as exc:
        raise InvalidInput(f"invalid arguments for {tool_name}: {exc}") from None

    if tool_name == "register_project_harness":
        assert isinstance(parsed, RegisterProjectHarnessInput)
        return register_harness(
            conn,
            project_id,
            name=parsed.name,
            harness_kind=parsed.harness_kind,
            script_content=parsed.script_content,
            filename=parsed.filename,
            source_fact_id=parsed.source_fact_id,
            metadata=parsed.metadata,
            baseline_request=parsed.baseline_request,
            self_test_fn=self_test_fn,
            data_dir=data_dir,
        )

    assert isinstance(parsed, ListProjectHarnessesInput)
    items = list_harnesses(
        conn,
        project_id,
        only_passed=parsed.only_passed,
        harness_kind=parsed.harness_kind,
    )
    return {"harnesses": items, "count": len(items)}
