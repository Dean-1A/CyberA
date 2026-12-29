from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from agent_dispatcher.api.dependencies import ApiDependencies
from agent_dispatcher.api.middleware import BodyLimitMiddleware
from agent_dispatcher.api.routes.approvals import create_approvals_router
from agent_dispatcher.api.routes.browser import create_browser_router
from agent_dispatcher.api.routes.environments import create_environments_router
from agent_dispatcher.api.routes.live_tools import create_live_tools_router
from agent_dispatcher.api.routes.llm import create_llm_router
from agent_dispatcher.api.routes.runs import create_runs_router
from agent_dispatcher.approvals import ApprovalService, EgressClassifier
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm.pool import PoolConfigError
from agent_dispatcher.llm.registry import RegistryError
from agent_dispatcher.persistence import Database
from agent_dispatcher.runs.daemon import DispatcherDaemon
from agent_dispatcher.runs.live_tools import LiveToolGateway
from agent_dispatcher.runs.result_preflight import ResultPreflightGateway
from agent_dispatcher.runs.rows import (
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherNotFound,
    DispatcherStateError,
)
from agent_dispatcher.runs.service import RunService


def create_app(
    config: DispatcherConfig,
    *,
    database: Database | None = None,
    daemon: DispatcherDaemon | None = None,
) -> FastAPI:
    owns_database = database is None
    db = database or Database(config.database_url)
    service = daemon.service if daemon is not None else RunService(db, config)
    approvals = (
        ApprovalService(db, config, service) if config.approval_profiles else None
    )
    classifier = (
        EgressClassifier(config, pool=service.pool) if approvals is not None else None
    )
    live_tools = LiveToolGateway(service, config)
    result_preflight = ResultPreflightGateway(service, config, client=live_tools.client)
    dependencies = ApiDependencies(
        config,
        approvals=approvals,
        classifier=classifier,
        daemon=daemon,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if daemon is not None:
            daemon.start()
        try:
            yield
        finally:
            if daemon is not None:
                daemon.close()
            live_tools.close()
            if classifier is not None:
                classifier.close()
            if owns_database:
                db.close()

    app = FastAPI(title="Agent Dispatcher", version="0.1.0", lifespan=lifespan)
    app.add_middleware(BodyLimitMiddleware)

    @app.middleware("http")
    async def private_admin_responses(request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/v1/admin/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.state.config = config
    app.state.database = db
    app.state.run_service = service
    app.state.approval_service = approvals
    app.state.live_tools = live_tools
    app.state.result_preflight = result_preflight

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc: RequestValidationError):
        details = []
        for err in exc.errors():
            loc = [str(part) for part in err.get("loc", ()) if part != "body"]
            secret = any(part == "api_key" for part in loc)
            details.append(
                {
                    "loc": loc,
                    "msg": "invalid" if secret else err.get("msg", "invalid"),
                    "type": err.get("type", "value_error"),
                }
            )
        return JSONResponse(status_code=422, content={"detail": details})

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request, exc):
        service.pool.registry.admission_paused = True
        return JSONResponse(status_code=503, content={"detail": "database_unavailable"})

    @app.exception_handler(RegistryError)
    async def registry_error(_request, exc):
        return JSONResponse(status_code=exc.status, content={"detail": exc.code})

    @app.exception_handler(PoolConfigError)
    async def pool_error(_request, exc):
        return JSONResponse(
            status_code=422, content={"detail": "model_configuration_unavailable"}
        )

    @app.exception_handler(DispatcherNotFound)
    async def not_found(_request, exc: DispatcherNotFound) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(DispatcherConflict)
    async def conflict(_request, exc: DispatcherConflict) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(DispatcherStateError)
    async def state_error(_request, exc: DispatcherStateError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(DispatcherAuthError)
    async def auth_error(_request, exc: DispatcherAuthError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @app.get("/health")
    def health() -> JSONResponse:
        if daemon is not None and (
            daemon.thread is None or not daemon.thread.is_alive()
        ):
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unhealthy",
                    "reason": "dispatcher_daemon_not_running",
                },
            )
        return JSONResponse(content={"status": "ok"})

    app.include_router(
        create_live_tools_router(live_tools, dependencies, result_preflight)
    )
    app.include_router(create_runs_router(config, service, dependencies))
    app.include_router(create_llm_router(service, dependencies))
    app.include_router(create_environments_router(dependencies))
    app.include_router(create_approvals_router(dependencies))
    app.include_router(create_browser_router(service, dependencies))
    return app
