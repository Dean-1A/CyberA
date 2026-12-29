"""Single Server composition root. No Dispatcher runtime or database side effects on import."""

from __future__ import annotations

import os
import time
from contextlib import ExitStack, asynccontextmanager, contextmanager
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from cyber_agent import __version__
from cyber_agent.api.errors import install_errors
from cyber_agent.api.middleware import BodyLimitMiddleware
from cyber_agent.api.routes.asset_ledger import router as asset_ledger_router
from cyber_agent.api.routes.cli_ops import router as cli_ops_router
from cyber_agent.api.routes.dispatcher_callbacks import create_callback_router
from cyber_agent.api.routes.login_browser import router as login_browser_router
from cyber_agent.api.routes.model_settings import (
    public_router as llm_public_router,
)
from cyber_agent.api.routes.model_settings import (
    router as model_settings_router,
)
from cyber_agent.api.routes.operator_requests import (
    router as operator_requests_router,
)
from cyber_agent.api.routes.project_accounts import (
    defaults_router as account_defaults_router,
)
from cyber_agent.api.routes.project_accounts import router as project_accounts_router
from cyber_agent.api.routes.project_login import router as project_login_router
from cyber_agent.api.routes.projects import router as projects_router
from cyber_agent.api.routes.reports import router as reports_router
from cyber_agent.api.routes.security import router as security_router
from cyber_agent.core.model_settings import ModelSettingsStore, SettingsError
from cyber_agent.core.projects.locks import ProjectLocks
from cyber_agent.core.projects.service import ProjectService
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.runs.coordinator import RunCoordinator
from cyber_agent.core.runs.model_admin import ModelAdminClient
from cyber_agent.core.scenarios import ScenarioRegistry
from cyber_agent.persistence.database import Database, SchemaError
from cyber_agent.reports.pi_report import ReportRunKind
from cyber_agent.scenarios.investigation.dast.adapter import DastScenario
from cyber_agent.scenarios.investigation.repository import (
    SolvingConflict,
    SolvingNotFound,
)
from cyber_agent.scenarios.investigation.routes import router as investigation_router
from cyber_agent.security.repository import (
    SecurityConflict,
    SecurityNotFound,
    SecurityRepository,
)


@contextmanager
def build_services(*, database=None, config=None, dispatcher_client=None,
                   start_coordinator=True,
                   model_admin_client=None, public_url=""):
    """Compose owned resources and unwind all of them in reverse construction order."""
    from cyber_agent.api.history import register_read_endpoint

    with ExitStack() as closers:
        def own(resource):
            closers.callback(resource.close)
            return resource

        owns_db = database is None
        if database is None:
            url = os.getenv("CYBER_AGENT_DATABASE_URL", "")
            if not url:
                raise SchemaError(
                    "CYBER_AGENT_DATABASE_URL is required; apply sql/mysql_schema.sql to a fresh MySQL database"
                )
            db = Database(
                url,
                namespace=(
                    config.namespace
                    if config
                    else os.getenv("CYBER_AGENT_NAMESPACE", "default")
                ),
            )
        else:
            db = database
        if owns_db:
            closers.callback(db.dispose)
        coordinator = None
        model_admin = model_admin_client
        if model_admin is None and config and config.admin_token:
            model_admin = own(ModelAdminClient(config.base_url, config.admin_token))
        if config and db.namespace != config.namespace:
            raise SchemaError(
                "Server database and Dispatcher client namespace mismatch"
            )
        db.verify_schema()
        register_read_endpoint(db, public_url)
        scenario_config = config or DispatcherServerConfig(
            base_url="", token="", callback_token="", namespace=db.namespace
        )
        if model_admin is None and scenario_config.admin_token:
            model_admin = own(ModelAdminClient(
                scenario_config.base_url, scenario_config.admin_token
            ))
        locks = ProjectLocks()
        scenarios = [
            # DAST targets arbitrary authorized entries; no platform client.
            own(DastScenario(db, scenario_config)),
        ]
        registry = ScenarioRegistry(scenarios)
        from cyber_agent.core.project_browser import browsers as project_browsers
        from cyber_agent.scenarios.investigation.dast.project_browser import (
            finish_project_handback,
        )

        # Route, wait tool and background recovery all finalize through this.
        project_browsers.handback_finalizer = (
            lambda session, receipt: finish_project_handback(
                db, locks, session, receipt, project_browsers
            )
        )
        if config:
            from cyber_agent.scenarios.investigation import retention

            retention_due = [0.0]

            def after_tick():
                project_browsers.recover()
                notified = [item.notify_transitions() for item in scenarios]
                if time.monotonic() >= retention_due[0]:
                    # Scheduled first: a failed sweep waits for the next interval.
                    retention_due[0] = time.monotonic() + retention.INTERVAL_SECONDS
                    retention.sweep(db)
                return notified

            coordinator = own(RunCoordinator(
                db,
                registry,
                config,
                client=dispatcher_client,
                locks=locks,
                on_tick=after_tick,
                run_kinds={ReportRunKind.task_kind: ReportRunKind(db)},
            ))
        project_service = ProjectService(db, registry, coordinator)
        services = SimpleNamespace(
            database=db,
            scenarios=registry,
            projects=project_service,
            coordinator=coordinator,
            security=SecurityRepository(),
            model_settings=ModelSettingsStore(db),
            model_admin=model_admin,
        )
        if coordinator:
            coordinator.results.recover_pending()
            if start_coordinator:
                coordinator.start()
        yield services


def _include_routers(app, config):
    app.include_router(model_settings_router)
    app.include_router(asset_ledger_router)
    app.include_router(login_browser_router)
    app.include_router(project_login_router)
    app.include_router(operator_requests_router)
    app.include_router(project_accounts_router)
    app.include_router(account_defaults_router)
    app.include_router(llm_public_router)
    app.include_router(projects_router)
    app.include_router(cli_ops_router)
    app.include_router(security_router)
    app.include_router(reports_router)
    app.include_router(investigation_router)
    from cyber_agent.scenarios.investigation.assets.routes import (
        router as assets_router,
    )
    from cyber_agent.scenarios.investigation.dast.routes import (
        router as dast_router,
    )

    app.include_router(assets_router)
    app.include_router(dast_router)
    if config:
        # The callback service is resolved after lifespan, rather than building
        # another Database/coordinator or consulting env variables on each request.
        class Results:
            def receive(self, body):
                return app.state.services.coordinator.results.receive(body)

            def preflight(self, body):
                return app.state.services.coordinator.results.preflight(body)

        app.include_router(
            create_callback_router(Results(), config.callback_token, config.namespace)
        )
        from cyber_agent.scenarios.investigation.live_tools import (
            create_router as create_live_tool_router,
        )

        app.include_router(
            create_live_tool_router(
                lambda: app.state.services.coordinator,
                config.callback_token,
                config.namespace,
            )
        )


def _serve_frontend(app, root):
    """SPA entry points; the client router owns everything below them."""

    @app.get("/", include_in_schema=False)
    def index():
        path = root / "index.html"
        if not path.is_file():
            raise HTTPException(503, "frontend assets are not installed")
        return FileResponse(path)

    @app.get("/projects/{path:path}", include_in_schema=False)
    def workspace(path: str):
        return index()

    @app.get("/settings/{path:path}", include_in_schema=False)
    def settings_page(path: str):
        return index()

    @app.get("/ledger/{path:path}", include_in_schema=False)
    def ledger_page(path: str):
        return index()

    @app.get("/login-browser/{path:path}", include_in_schema=False)
    def login_browser_page(path: str):
        return index()

    if root.is_dir():
        app.mount("/static", StaticFiles(directory=str(root)), name="static")


def create_app(
    *,
    database=None,
    dispatcher_config=None,
    dispatcher_client=None,
    start_coordinator=True,
    frontend_dir=None,
    model_admin_client=None,
):
    config = dispatcher_config or DispatcherServerConfig.from_env()
    from cyber_agent.api.history import HistoryMiddleware

    public_url = os.getenv("CYBER_AGENT_PUBLIC_URL", "").strip()

    source_frontend = Path(__file__).resolve().parents[2] / "web" / "dist"
    packaged_frontend = Path(__file__).parent / "_frontend"
    root = Path(
        frontend_dir
        or os.getenv("CYBER_AGENT_FRONTEND_DIR")
        or (source_frontend if source_frontend.is_dir() else packaged_frontend)
    ).resolve()

    @asynccontextmanager
    async def lifespan(app):
        with build_services(
            database=database, config=config, dispatcher_client=dispatcher_client,
            start_coordinator=start_coordinator,
            model_admin_client=model_admin_client,
            public_url=public_url,
        ) as container:
            app.state.services = container
            from cyber_agent.scenarios.investigation import (
                pacing,
                policy_engine,
                request_headers,
            )

            # The gateway's pacing, header and scope-policy maps may predate this process (or be gone).
            pacing.republish(container.database)
            request_headers.republish(container.database)
            try:
                policy_engine.republish_gateway_policies(container.database)
            except Exception:
                pass
            yield

    app = FastAPI(title="CyberA", version=__version__, lifespan=lifespan)
    app.add_middleware(
        BodyLimitMiddleware,
        max_bytes=int(os.getenv("CYBER_AGENT_MAX_BODY_BYTES", str(8 * 1024 * 1024))),
    )
    handle_domain = install_errors(app)
    app.add_exception_handler(SolvingConflict, handle_domain)
    app.add_exception_handler(SolvingNotFound, handle_domain)

    @app.exception_handler(SettingsError)
    async def settings_error(request, exc):
        return JSONResponse(
            {"error": {"code": exc.code, "message": exc.message}},
            status_code=exc.status,
        )

    @app.middleware("http")
    async def private_admin_responses(request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/admin/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(HistoryMiddleware)

    for exception in (
        SecurityNotFound,
    ):
        app.add_exception_handler(exception, handle_domain)
    app.add_exception_handler(SecurityConflict, handle_domain)
    _include_routers(app, config)

    @app.get("/api/config")
    def frontend_config():
        return {}

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.api_route(
        "/internal/oob/callback/{token:path}",
        methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    async def internal_oob_callback(token: str, request: Request):
        from cyber_agent.scenarios.investigation import oob_service

        container = getattr(request.app.state, "services", None)
        if container is None:
            return JSONResponse({"ok": False, "matched": False}, status_code=503)

        host = request.headers.get("host", "")
        extracted = oob_service.extract_oob_token(
            token,
            host=host,
            query_params=request.query_params,
        )
        if not extracted:
            return JSONResponse({"ok": True, "matched": False}, status_code=200)

        body_bytes = await request.body()
        body_preview = body_bytes[: oob_service.MAX_RAW_REQUEST_CHARS].decode(
            "utf-8", errors="replace"
        )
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

        with container.database.transaction() as conn:
            result = oob_service.record_oob_interaction(
                conn,
                extracted,
                protocol=protocol,
                remote_addr=remote_addr,
                raw_request=raw_request,
                headers=raw_headers,
                metadata=metadata,
            )
        return JSONResponse({"ok": True, "matched": bool(result)}, status_code=200)

    _serve_frontend(app, root)
    return app


app = create_app()
