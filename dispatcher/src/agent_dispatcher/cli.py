from __future__ import annotations

import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import uvicorn

from agent_dispatcher.api import create_app
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.persistence import Database
from agent_dispatcher.runs.daemon import DispatcherDaemon
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes import create_runtime


def manage(config, action, server):
    # 管理 CLI 只走 API；不实例化 Database、不启动 runtime、不直写配置。
    parsed = urlsplit(server)
    if (
        (
            parsed.scheme != "https"
            and not (
                parsed.scheme == "http"
                and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            )
        )
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise SystemExit("admin server requires HTTPS or loopback HTTP origin")
    if config.llm_registry is None:
        raise SystemExit("registry admin configuration required")
    try:
        payload = json.load(sys.stdin) if action in {"preview", "apply"} else None
        with httpx.Client(trust_env=False, timeout=30) as client:
            response = client.request(
                "POST" if payload is not None else "GET",
                server.rstrip("/") + "/v1/admin/llm/" + action,
                headers={
                    "Authorization": "Bearer "
                    + config.llm_registry.admin_token.get_secret_value()
                },
                json=payload,
            )
        if response.is_error:
            raise SystemExit(
                f"admin request failed (HTTP {response.status_code}) {response.text[:500]}"
            )
        print(json.dumps(response.json(), ensure_ascii=False))
    except (ValueError, httpx.HTTPError):
        raise SystemExit("admin request failed") from None


def main() -> None:
    parser = argparse.ArgumentParser(prog="agent-dispatcher")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument(
        "--llm-config", choices=["config", "preview", "apply", "status", "leases"]
    )
    parser.add_argument("--server", default="http://127.0.0.1:8090")
    args = parser.parse_args()
    config = DispatcherConfig.load(args.config)
    if args.llm_config:
        manage(config, args.llm_config, args.server)
        return
    database = Database(config.database_url)
    runtime = create_runtime(database, config)
    service = RunService(database, config)
    daemon = DispatcherDaemon(service, config, runtime)
    log_config = deepcopy(uvicorn.config.LOGGING_CONFIG)
    log_config["loggers"]["agent_dispatcher.model_requests"] = {
        "handlers": ["default"], "level": "INFO", "propagate": False,
    }
    try:
        uvicorn.run(
            create_app(config, database=database, daemon=daemon),
            host=args.host,
            port=args.port,
            log_config=log_config,
        )
    finally:
        database.close()


if __name__ == "__main__":
    main()
