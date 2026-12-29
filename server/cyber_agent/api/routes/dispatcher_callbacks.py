"""Dispatcher result transport; business state is owned by ResultService."""

from dispatcher_contracts import CallbackAck, ResultCallback, ResultPreflight
from fastapi import APIRouter, Header

from cyber_agent.core.errors import (
    DependencyUnavailable,
    ResourceMissing,
    StateConflict,
)
from cyber_agent.core.projects.models import (
    ProjectCapabilityUnavailable,
    ProjectNotFound,
)
from cyber_agent.core.runs.callbacks import ResultService, authenticate_dispatcher
from cyber_agent.core.runs.repository import RunConflict, RunNotFound


class _CallbackResultMissing(ResourceMissing):
    code = "callback_result_missing"


class _CallbackResultConflict(StateConflict):
    code = "callback_result_conflict"


def create_callback_router(
    service: ResultService, token: str, namespace: str = "default"
) -> APIRouter:
    if not token:
        raise ValueError("callback service token must not be empty")
    router = APIRouter(prefix="/internal/dispatcher", tags=["dispatcher-callbacks"])

    @router.post("/result", response_model=CallbackAck)
    def receive(
        body: ResultCallback,
        authorization: str | None = Header(default=None),
        x_dispatcher_namespace: str = Header(default="default"),
    ) -> CallbackAck:
        authenticate_dispatcher(authorization, x_dispatcher_namespace, token, namespace)
        return _answer(service.receive, body)

    @router.post("/result-preflight", response_model=CallbackAck)
    def preflight(
        body: ResultPreflight,
        authorization: str | None = Header(default=None),
        x_dispatcher_namespace: str = Header(default="default"),
    ) -> CallbackAck:
        """Same checks as /result, nothing stored; /result still decides."""
        authenticate_dispatcher(authorization, x_dispatcher_namespace, token, namespace)
        return _answer(service.preflight, body)

    return router


def _answer(handle, body) -> CallbackAck:
    try:
        return handle(body)
    except (RunNotFound, ProjectNotFound) as exc:
        raise _CallbackResultMissing(str(exc)) from exc
    except RunConflict as exc:
        raise _CallbackResultConflict(str(exc)) from exc
    except ProjectCapabilityUnavailable as exc:
        raise DependencyUnavailable(str(exc)) from exc
