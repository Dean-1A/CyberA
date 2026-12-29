from __future__ import annotations

from typing import Literal

from dispatcher_contracts.model_faults import ClearBindingFault
from dispatcher_contracts.registry import LlmConfigChange, LlmLeaseList, LlmLeaseView
from fastapi import APIRouter, Depends, HTTPException, Path, Query

from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.llm.binding_faults import binding_fault_views, clear_binding_fault
from agent_dispatcher.llm.capacity import directory
from agent_dispatcher.llm.generation import GenerateRequest, generate
from agent_dispatcher.llm.streaming import generate_stream


def create_llm_router(service, dependencies):
    router = APIRouter()
    registry = service.pool.registry
    admin = APIRouter(
        prefix="/v1/admin/llm", dependencies=[Depends(dependencies.admin)]
    )

    @admin.get("/config")
    def config():
        return registry.view()

    @admin.post("/preview")
    def preview(change: LlmConfigChange):
        return registry.preview(change)

    @admin.post("/apply")
    def apply(change: LlmConfigChange):
        return registry.apply(change)

    @admin.get("/status")
    def status():
        registry.refresh()
        return registry.status()

    @admin.get("/binding-faults")
    def binding_faults():
        return binding_fault_views(service.database)

    @admin.get("/gateway-breakers")
    def gateway_breakers():
        return service.pool.breakers.views()

    @admin.post("/gateway-breakers/{key_id}/clear")
    def clear_gateway_breaker(key_id: str = Path(max_length=128)):
        if not service.pool.breakers.clear(key_id):
            raise HTTPException(404, "Key is not paused")
        return service.pool.breakers.views()

    @admin.post("/binding-faults/clear")
    def clear_fault(body: ClearBindingFault):
        clear_binding_fault(
            service.database, body.key_id, body.model_id, body.expected_revision
        )
        return binding_fault_views(service.database)

    @admin.get("/leases")
    def leases(
        state: Literal["reserved", "running", "releasing", "uncertain", "released"]
        | None = None,
        key_id: str | None = Query(None, max_length=128),
        model_id: str | None = Query(None, max_length=128),
        limit: int = Query(100, ge=1, le=200),
    ):
        rows = lease_store.list_leases(service.database, service.config.namespace, state=state, key_id=key_id, model_id=model_id, limit=limit)
        return LlmLeaseList(
            leases=[
                LlmLeaseView(**{k: r[k] for k in LlmLeaseView.model_fields})
                for r in rows
            ]
        )

    @router.get("/v1/llm/models")
    def models(client_id: str = Depends(dependencies.client_id)):
        return directory(service.pool, client_id)

    @router.post("/v1/llm/generate")
    def generate_text(
        body: GenerateRequest, client_id: str = Depends(dependencies.client_id)
    ):
        return generate(service.pool, client_id, body)

    @router.post("/v1/llm/generate/stream")
    async def stream_text(
        body: GenerateRequest, client_id: str = Depends(dependencies.client_id)
    ):
        return generate_stream(service.pool, client_id, body)

    router.include_router(admin)
    return router
