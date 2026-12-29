from __future__ import annotations

from dispatcher_contracts import ExecutionEnvironment
from fastapi import APIRouter, Depends, HTTPException

from agent_dispatcher.api.dependencies import ApiDependencies


def create_environments_router(dependencies: ApiDependencies) -> APIRouter:
    router = APIRouter()

    @router.get(
        "/v1/environments/{environment_id}",
        response_model=ExecutionEnvironment,
    )
    def get_environment(
        environment_id: str,
        client: str = Depends(dependencies.client_id),
    ) -> ExecutionEnvironment:
        try:
            return dependencies.require_runtime().get(environment_id, client)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc

    @router.post(
        "/v1/environments/{environment_id}/stop",
        response_model=ExecutionEnvironment,
    )
    def stop_environment(
        environment_id: str,
        client: str = Depends(dependencies.client_id),
    ) -> ExecutionEnvironment:
        runtime = dependencies.require_runtime()
        try:
            handle = runtime.handle(environment_id, client)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        runtime.stop(handle)
        return runtime.get(environment_id, client)

    @router.post(
        "/v1/environments/{environment_id}/destroy",
        response_model=ExecutionEnvironment,
    )
    def destroy_environment(
        environment_id: str,
        client: str = Depends(dependencies.client_id),
    ) -> ExecutionEnvironment:
        runtime = dependencies.require_runtime()
        try:
            handle = runtime.handle(environment_id, client)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        runtime.destroy(handle)
        return runtime.get(environment_id, client)

    return router
