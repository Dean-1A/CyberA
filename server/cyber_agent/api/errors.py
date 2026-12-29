import httpx
from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from cyber_agent.core.errors import (
    AuthenticationFailure,
    DependencyFailure,
    DependencyUnavailable,
    DomainError,
    InvalidInput,
    PayloadTooLarge,
    PermissionDenied,
    ResourceExpired,
    ResourceMissing,
    StateConflict,
    StorageExhausted,
)
from cyber_agent.core.projects.models import (
    ProjectCapabilityUnavailable,
    ProjectNotFound,
    ProjectTypeMismatch,
)
from cyber_agent.core.runs.repository import RunConflict, RunNotFound
from cyber_agent.persistence.database import ContentionError, DuplicateKeyError

DOMAIN_STATUS = (
    (AuthenticationFailure, 401),
    (PermissionDenied, 403),
    (ResourceMissing, 404),
    (StateConflict, 409),
    (ResourceExpired, 410),
    (PayloadTooLarge, 413),
    (InvalidInput, 422),
    (DependencyFailure, 502),
    (DependencyUnavailable, 503),
    (StorageExhausted, 507),
)


def domain_status(exc: DomainError) -> int:
    return next(status for failure, status in DOMAIN_STATUS if isinstance(exc, failure))


def install_errors(app):
    def response(status, code, message):
        return JSONResponse(
            status_code=status, content={"error": {"code": code, "message": message}}
        )

    def core_handler(status):
        async def handle(request, exc):
            return response(status, getattr(exc, "code", f"http_{status}"), str(exc))

        return handle

    for failure, status in DOMAIN_STATUS:
        app.add_exception_handler(failure, core_handler(status))

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return response(exc.status_code, f"http_{exc.status_code}", str(exc.detail))

    @app.exception_handler(httpx.HTTPError)
    async def upstream_error(request: Request, exc):
        if isinstance(exc, httpx.HTTPStatusError):
            detail = (exc.response.text or "").strip()[:1000] or exc.response.reason_phrase
            return response(
                502,
                "upstream_rejected",
                f"upstream HTTP {exc.response.status_code}: {detail}",
            )
        return response(
            502,
            "upstream_unavailable",
            f"upstream unreachable ({type(exc).__name__}); local state was preserved",
        )

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        # ValidationError strings can echo user content, including capabilities.
        return response(
            422, "invalid_request", "request fields do not match this endpoint"
        )

    async def domain_error(request: Request, exc):
        if isinstance(exc, LookupError):
            status = 404
        elif isinstance(exc, (ProjectTypeMismatch, ProjectCapabilityUnavailable)):
            status = 409
        else:
            status = 409
        return response(status, getattr(exc, "code", "conflict"), str(exc)[:4000])

    for exception in (
        ProjectNotFound,
        ProjectTypeMismatch,
        ProjectCapabilityUnavailable,
        RunConflict,
        RunNotFound,
        DuplicateKeyError,
        ContentionError,
    ):
        app.add_exception_handler(exception, domain_error)
    return domain_error
