"""HTTP-first API client with strict token transport and error handling."""

from __future__ import annotations

import ipaddress
import json
import math
import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import httpx
import yaml

from cyber_agent.cli_app.errors import CliError, UsageError

DEFAULT_SERVER_URL = "http://127.0.0.1:8000"
DEFAULT_ADMIN_TOKEN_ENV = "CYBER_AGENT_ADMIN_TOKEN"
DEFAULT_TIMEOUT = 30.0


def quote_segment(value: Any) -> str:
    """URL-encode a dynamic path segment so '/', '..', '?', '#' cannot escape its slot."""
    return quote(str(value), safe="")


def normalize_base_url(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise UsageError(f"Invalid HTTP(S) URL: {url!r}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise UsageError(f"Invalid port in URL {url!r}: {exc}") from None
    if parsed.username or parsed.password:
        raise UsageError("Credentials must not be embedded in server URLs")
    return cleaned


def is_https_or_loopback(url: str) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme == "https":
        return True
    if parsed.scheme != "http" or not parsed.hostname:
        return False
    host = parsed.hostname.lower().strip("[]")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def format_http_error(response: httpx.Response) -> tuple[str, str | None]:
    status = response.status_code
    error_code: str | None = None
    try:
        payload = response.json()
    except Exception:
        payload = None

    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, dict):
            error_code = str(err.get("code") or "") or None
            msg = str(err.get("message") or "").strip()
            if error_code and msg:
                return f"HTTP {status} [{error_code}]: {msg}", error_code
            if msg:
                return f"HTTP {status}: {msg}", error_code
            if error_code:
                return f"HTTP {status} [{error_code}]", error_code

        detail = payload.get("detail")
        if isinstance(detail, str) and detail.strip():
            return f"HTTP {status}: {detail.strip()}", error_code
        if isinstance(detail, list):
            parts: list[str] = []
            for item in detail:
                if isinstance(item, dict):
                    loc = ".".join(str(p) for p in item.get("loc", []) if p != "body")
                    msg = str(item.get("msg") or "invalid")
                    parts.append(f"{loc}: {msg}" if loc else msg)
                else:
                    parts.append(str(item))
            if parts:
                return f"HTTP {status}: {'; '.join(parts)}", error_code

    text = (response.text or "").strip()
    if text:
        snippet = text if len(text) <= 240 else text[:237] + "..."
        return f"HTTP {status}: {snippet}", error_code
    return f"HTTP {status} {response.reason_phrase or ''}".strip(), error_code


def load_structured_file(path_str: str) -> Any:
    path = Path(path_str)
    if not path.is_file():
        raise UsageError(f"File not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"Could not read file {path}: {exc}") from None
    try:
        if path.suffix.lower() == ".json":
            return json.loads(raw)
        return yaml.safe_load(raw)
    except (ValueError, yaml.YAMLError) as exc:
        raise UsageError(f"Could not parse {path}: {exc}") from None


def parse_bool(raw: str, flag_name: str = "value") -> bool:
    lowered = raw.strip().lower()
    if lowered in {"true", "1", "yes", "on"}:
        return True
    if lowered in {"false", "0", "no", "off"}:
        return False
    raise UsageError(f"Invalid boolean for {flag_name}: {raw!r} (expected true|false)")


def find_repo_root() -> Path | None:
    """Locate the monorepo root containing server/ and container/dast/skills/."""
    candidates: list[Path] = []
    cwd = Path.cwd().resolve()
    candidates.extend([cwd, *cwd.parents])
    here = Path(__file__).resolve()
    candidates.extend(here.parents)
    seen: set[Path] = set()
    for path in candidates:
        if path in seen:
            continue
        seen.add(path)
        if (path / "container" / "dast" / "skills").is_dir() or (
            path / "server" / "scripts" / "local" / "cyber-agent.sh"
        ).is_file():
            return path
    return None


class ApiClient:
    """Thin HTTP client for CyberA Server (and optional Dispatcher)."""

    def __init__(
        self,
        base_url: str,
        *,
        admin_token_env: str = DEFAULT_ADMIN_TOKEN_ENV,
        timeout: float = DEFAULT_TIMEOUT,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = normalize_base_url(base_url)
        self.admin_token_env = admin_token_env or DEFAULT_ADMIN_TOKEN_ENV
        if not math.isfinite(timeout) or timeout <= 0:
            raise UsageError(f"--timeout must be a finite positive number, got: {timeout!r}")
        self.timeout = timeout
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout,
            trust_env=False,
            follow_redirects=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> ApiClient:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def admin_token(self) -> str:
        return os.getenv(self.admin_token_env, "").strip()

    def _headers(self, *, admin: bool) -> dict[str, str]:
        # Deliberately omit Origin and Sec-Fetch-Site so Server same_origin() passes.
        headers: dict[str, str] = {"Accept": "application/json, text/plain, */*"}
        if admin:
            token = self.admin_token()
            if not token:
                raise CliError(
                    f"Admin token is required; set environment variable {self.admin_token_env}",
                    exit_code=1,
                )
            if not is_https_or_loopback(self.base_url):
                raise CliError(
                    f"Refusing to send bearer token over non-loopback HTTP: {self.base_url}",
                    exit_code=1,
                )
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        data: dict[str, Any] | None = None,
        files: Any = None,
        admin: bool = False,
        expect: Literal["json", "text", "bytes", "raw"] = "json",
    ) -> Any:
        clean_params = (
            {k: v for k, v in params.items() if v is not None} if params else None
        )
        headers = self._headers(admin=admin)
        try:
            response = self._client.request(
                method.upper(),
                path,
                params=clean_params,
                json=json_body,
                data=data,
                files=files,
                headers=headers,
            )
        except httpx.TimeoutException:
            raise CliError(
                f"Request timed out ({method.upper()} {self.base_url}{path})",
                exit_code=1,
            ) from None
        except httpx.HTTPError as exc:
            raise CliError(
                f"Request failed ({method.upper()} {self.base_url}{path}): {exc}",
                exit_code=1,
            ) from None

        if expect == "raw":
            return response

        if response.status_code >= 400:
            message, error_code = format_http_error(response)
            raise CliError(
                message,
                exit_code=1,
                status_code=response.status_code,
                error_code=error_code,
            )

        if response.status_code == 204:
            return None

        if expect == "bytes":
            return response.content
        if expect == "text":
            return response.text

        if not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            return response.text

    def get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        admin: bool = False,
        expect: Literal["json", "text", "bytes", "raw"] = "json",
    ) -> Any:
        return self.request("GET", path, params=params, admin=admin, expect=expect)

    def post(
        self,
        path: str,
        *,
        json_body: Any = None,
        data: dict[str, Any] | None = None,
        files: Any = None,
        params: dict[str, Any] | None = None,
        admin: bool = False,
        expect: Literal["json", "text", "bytes", "raw"] = "json",
    ) -> Any:
        return self.request(
            "POST",
            path,
            params=params,
            json_body=json_body,
            data=data,
            files=files,
            admin=admin,
            expect=expect,
        )

    def put(
        self,
        path: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        admin: bool = False,
        expect: Literal["json", "text", "bytes", "raw"] = "json",
    ) -> Any:
        return self.request(
            "PUT",
            path,
            params=params,
            json_body=json_body,
            admin=admin,
            expect=expect,
        )

    def delete(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        admin: bool = False,
    ) -> Any:
        return self.request("DELETE", path, params=params, admin=admin)
