"""Runtime server, local service lifecycle, and environment doctor commands."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from cyber_agent.cli_app.client import ApiClient, find_repo_root, is_https_or_loopback
from cyber_agent.cli_app.errors import CliError, UsageError
from cyber_agent.cli_app.output import OutputRenderer


def cmd_serve(args, *, parser, uvicorn_run) -> int:
    if not os.getenv("CYBER_AGENT_DATABASE_URL"):
        parser.error(
            "CYBER_AGENT_DATABASE_URL must point to an initialized MySQL database"
        )
    # DSNs (including credentials) are deliberately read from env, not process argv.
    # Callback source checks require the actual peer, not caller-supplied X-Forwarded-For.
    uvicorn_run(
        "cyber_agent.app:app",
        host=args.host,
        port=args.port,
        workers=1,
        proxy_headers=False,
    )
    return 0


def cmd_service(args, renderer: OutputRenderer) -> int:
    repo_root = find_repo_root()
    action = args.service_action

    if action in {"start", "stop", "status"}:
        if repo_root is None:
            raise CliError("Could not locate repository root with server/scripts/local/cyber-agent.sh")
        script = repo_root / "server" / "scripts" / "local" / "cyber-agent.sh"
        if not script.is_file():
            raise CliError(f"Local service script not found: {script}")
        cmd = ["bash", str(script), "service", action]
    elif action in {"up", "down"}:
        if repo_root is None:
            raise CliError("Could not locate repository root with deploy/local/compose.yaml")
        compose_file = repo_root / "deploy" / "local" / "compose.yaml"
        if not compose_file.is_file():
            raise CliError(f"Compose file not found: {compose_file}")
        if not shutil.which("docker"):
            raise CliError("docker CLI is not installed or not in PATH")
        cmd = ["docker", "compose", "-f", str(compose_file), action]
        if action == "up":
            cmd.append("-d")
    else:
        raise UsageError(f"Unknown service action: {action}")

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    payload = {
        "action": action,
        "command": cmd,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }
    if renderer.mode in {"json", "yaml"}:
        renderer.emit(payload)
    else:
        if proc.stdout:
            renderer.stdout.write(proc.stdout)
            if not proc.stdout.endswith("\n"):
                renderer.stdout.write("\n")
        if proc.stderr:
            renderer.stderr.write(proc.stderr)
            if not proc.stderr.endswith("\n"):
                renderer.stderr.write("\n")
        renderer.stdout.flush()
        renderer.stderr.flush()
    return proc.returncode


def _probe_url(url: str, timeout: float = 5.0) -> tuple[bool, int | None, Any, str]:
    try:
        with httpx.Client(
            timeout=timeout, trust_env=False, follow_redirects=False
        ) as client:
            resp = client.get(url)
        try:
            body = resp.json()
        except Exception:
            body = resp.text.strip()[:160]
        return resp.status_code < 400, resp.status_code, body, ""
    except httpx.HTTPError as exc:
        return False, None, None, str(exc)


def _sanitize_dispatcher_url(raw_url: str) -> str:
    """Validate and strip any embedded userinfo from a dispatcher URL."""
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise UsageError("Invalid dispatcher URL (expected http:// or https://)")
    try:
        port = parsed.port
    except ValueError:
        raise UsageError("Invalid port in dispatcher URL") from None
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port is not None else host
    path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme, netloc, path, "", ""))


def _make_check(name: str, status: str, detail: str, *, ok: bool | None = None) -> dict[str, Any]:
    is_ok = (status not in {"fail", "skip"}) if ok is None else ok
    return {
        "check": name,
        "status": status,
        "ok": is_ok,
        "detail": detail,
    }


def cmd_doctor(
    args,
    client: ApiClient,
    renderer: OutputRenderer,
    *,
    dispatcher_url: str | None = None,
) -> int:
    checks: list[dict[str, Any]] = []
    server_ok = False

    # 1. Server /health
    try:
        health = client.get("/health")
        server_ok = isinstance(health, dict) and health.get("status") == "ok"
        checks.append(
            _make_check(
                "server.health",
                "ok" if server_ok else "fail",
                f"{client.base_url}/health -> {health}",
                ok=server_ok,
            )
        )
    except CliError as exc:
        checks.append(_make_check("server.health", "fail", exc.message, ok=False))

    # 2. Runtime profiles
    try:
        profiles = client.get("/api/projects/runtime-profiles")
        plist = profiles.get("profiles", []) if isinstance(profiles, dict) else []
        default_p = profiles.get("default") if isinstance(profiles, dict) else None
        checks.append(
            _make_check(
                "server.runtime_profiles",
                "ok" if plist else "warn",
                f"default={default_p or '-'}, profiles={','.join(plist) or '(none)'}",
                ok=True,
            )
        )
    except CliError as exc:
        checks.append(
            _make_check(
                "server.runtime_profiles",
                "fail" if server_ok else "skip",
                exc.message,
                ok=False,
            )
        )

    # 3. Dispatcher /health & /v1/capabilities
    raw_disp = (dispatcher_url or os.getenv("CYBER_AGENT_DISPATCHER_URL", "")).strip()
    if raw_disp:
        disp = _sanitize_dispatcher_url(raw_disp)
        ok, code, body, err = _probe_url(f"{disp}/health", timeout=min(client.timeout, 10.0))
        checks.append(
            _make_check(
                "dispatcher.health",
                "ok" if ok else "fail",
                f"{disp}/health -> {code} {body}" if code else err,
                ok=ok,
            )
        )
        cap_ok, cap_code, cap_body, cap_err = _probe_url(
            f"{disp}/v1/capabilities", timeout=min(client.timeout, 10.0)
        )
        if cap_ok and isinstance(cap_body, dict):
            rp = cap_body.get("runtime_profiles") or []
            detail = f"runtime_profiles={','.join(rp) if isinstance(rp, list) else rp}"
            status = "ok"
            cap_check_ok = True
        elif cap_code in {401, 403}:
            detail = f"HTTP {cap_code} (auth required on direct dispatcher probe)"
            status = "info"
            cap_check_ok = True
        else:
            detail = f"HTTP {cap_code}" if cap_code else cap_err
            status = "warn" if ok else "fail"
            cap_check_ok = ok
        checks.append(
            _make_check(
                "dispatcher.capabilities",
                status,
                detail,
                ok=cap_check_ok,
            )
        )
    else:
        checks.append(
            _make_check(
                "dispatcher",
                "info",
                "CYBER_AGENT_DISPATCHER_URL not set (optional for remote CLI)",
                ok=True,
            )
        )

    # 4. Admin model status (when admin token is present)
    token = client.admin_token()
    if token:
        if not is_https_or_loopback(client.base_url):
            checks.append(
                _make_check(
                    "admin.model_status",
                    "warn",
                    f"Skipped: refusing bearer auth over non-loopback HTTP ({client.base_url})",
                    ok=True,
                )
            )
        else:
            try:
                status_data = client.get("/api/admin/llm/status", admin=True)
                if not isinstance(status_data, dict):
                    checks.append(
                        _make_check(
                            "admin.model_status",
                            "fail",
                            f"unexpected status payload: {status_data!r}",
                            ok=False,
                        )
                    )
                else:
                    ready = status_data.get("ready")
                    admission_paused = status_data.get("admission_paused")
                    version = status_data.get("version")
                    loaded_version = status_data.get("loaded_version")
                    reason = status_data.get("reason")
                    parts = [
                        f"ready={ready}",
                        f"admission_paused={admission_paused}",
                        f"version={version}",
                        f"loaded_version={loaded_version}",
                    ]
                    if reason:
                        parts.append(f"reason={reason}")
                    is_healthy = ready is not False and admission_paused is not True
                    checks.append(
                        _make_check(
                            "admin.model_status",
                            "ok" if is_healthy else "fail",
                            ", ".join(parts),
                            ok=is_healthy,
                        )
                    )
            except CliError as exc:
                checks.append(
                    _make_check("admin.model_status", "fail", exc.message, ok=False)
                )
            if getattr(args, "deep", False):
                try:
                    faults = client.get("/api/admin/llm/binding-faults", admin=True)
                    raw_faults = (
                        faults.get("bindings", faults.get("faults", []))
                        if isinstance(faults, dict)
                        else []
                    )
                    fault_list = (
                        [
                            b
                            for b in raw_faults
                            if isinstance(b, dict) and b.get("cleared_at") is None
                        ]
                        if isinstance(raw_faults, list)
                        else []
                    )
                    kinds = sorted(
                        {
                            str(b["fault"].get("kind"))
                            for b in fault_list
                            if isinstance(b.get("fault"), dict) and b["fault"].get("kind")
                        }
                    )
                    detail = f"active_faults={len(fault_list)}"
                    if kinds:
                        detail += f" ({', '.join(kinds)})"
                    checks.append(
                        _make_check(
                            "admin.binding_faults",
                            "warn" if fault_list else "ok",
                            detail,
                            ok=True,
                        )
                    )
                except CliError as exc:
                    checks.append(
                        _make_check("admin.binding_faults", "fail", exc.message, ok=False)
                    )
    else:
        checks.append(
            _make_check(
                "admin.model_status",
                "info",
                f"{client.admin_token_env} not set (admin checks skipped)",
                ok=True,
            )
        )

    if getattr(args, "deep", False):
        try:
            pub_models = client.get("/api/llm/models")
            mlist = (
                pub_models.get("models", []) if isinstance(pub_models, dict) else []
            )
            checks.append(
                _make_check(
                    "server.public_models",
                    "ok",
                    f"available_models={len(mlist)}",
                    ok=True,
                )
            )
        except CliError as exc:
            checks.append(
                _make_check("server.public_models", "fail", exc.message, ok=False)
            )

    # 5. Local env presence (never print secrets/credentials!)
    db_url = os.getenv("CYBER_AGENT_DATABASE_URL", "").strip()
    if db_url:
        scheme = urlsplit(db_url).scheme or "configured"
        db_detail = f"set (scheme={scheme})"
        db_status = "ok"
    else:
        db_detail = "not set (required only for local `cyber-agent serve`)"
        db_status = "info"
    checks.append(
        _make_check("env.CYBER_AGENT_DATABASE_URL", db_status, db_detail, ok=True)
    )

    traffic_dir = os.getenv("CYBER_AGENT_TRAFFIC_DIR", "").strip()
    if traffic_dir:
        exists = Path(traffic_dir).is_dir()
        checks.append(
            _make_check(
                "env.CYBER_AGENT_TRAFFIC_DIR",
                "ok" if exists else "warn",
                f"{traffic_dir} ({'exists' if exists else 'missing on disk'})",
                ok=True,
            )
        )
    else:
        checks.append(
            _make_check("env.CYBER_AGENT_TRAFFIC_DIR", "info", "not set", ok=True)
        )

    overall_ok = all(c["ok"] for c in checks)
    payload = {
        "ok": overall_ok,
        "server_url": client.base_url,
        "deep": bool(getattr(args, "deep", False)),
        "checks": checks,
    }
    renderer.emit(
        payload,
        headers=["CHECK", "STATUS", "DETAIL"],
        rows=[(c["check"], c["status"], c["detail"]) for c in checks],
        max_col_width=96,
    )
    return 0 if overall_ok else 1
