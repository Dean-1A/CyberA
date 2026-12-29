"""Admin-only, same-origin model management. Never expose Dispatcher admin credentials."""

import hmac
import os
from contextlib import nullcontext
from typing import Annotated, Literal

from dispatcher_contracts.model_faults import ClearBindingFault
from dispatcher_contracts.registry import LlmConfigChange
from fastapi import APIRouter, Depends, Header, HTTPException, Query

from cyber_agent.api.dependencies import services
from cyber_agent.core.model_settings import SettingsChange, SettingsError


def require_admin(authorization: str | None = Header(default=None)):
    expected = os.getenv("CYBER_AGENT_ADMIN_TOKEN", "")
    if not expected:
        raise HTTPException(503, "model management is not configured")
    if authorization is None:
        raise HTTPException(401, "admin token required")
    prefix = "Bearer "
    if not authorization.startswith(prefix) or not hmac.compare_digest(
        authorization[len(prefix) :].encode(), expected.encode()
    ):
        raise HTTPException(403, "admin access required")


router = APIRouter(
    prefix="/api/admin", tags=["model-settings"], dependencies=[Depends(require_admin)]
)
Services = Annotated[object, Depends(services)]


def registry(container):
    if container.model_admin is None:
        raise HTTPException(503, "Dispatcher management is not configured")
    return container.model_admin


@router.get("/llm/{operation}")
def registry_read(
    operation: Literal["config", "status", "leases", "binding-faults"],
    container: Services,
    state: str | None = Query(None, max_length=32),
    key_id: str | None = Query(None, max_length=128),
    model_id: str | None = Query(None, max_length=128),
    cursor: str | None = Query(None, max_length=2048),
    limit: int = Query(100, ge=1, le=500),
):
    params = {
        k: v
        for k, v in dict(
            state=state, key_id=key_id, model_id=model_id, cursor=cursor, limit=limit
        ).items()
        if v is not None
    }
    return registry(container).request(
        operation, params=params if operation == "leases" else None
    )


@router.post("/llm/{operation}")
def registry_change(
    operation: Literal["preview", "apply"], body: LlmConfigChange, container: Services
):
    with container.model_settings.lock:
        if body.delete_models:
            routes = container.model_settings.get().stage_routes
            references = [
                f"{scenario}/{stage}"
                for scenario, stages in routes.items()
                for stage, pool in stages.items()
                if set(pool) & set(body.delete_models)
            ]
            if references:
                raise SettingsError(
                    "model_still_referenced",
                    409,
                    message="请先移除阶段配置中的模型引用：" + "、".join(references),
                )
        return registry(container).request(operation, change=body)


@router.post("/llm/binding-faults/clear")
def binding_fault_clear(body: ClearBindingFault, container: Services):
    return registry(container).request("binding-faults/clear", change=body)


@router.get("/model-settings")
def settings_read(container: Services):
    from cyber_agent.core.model_settings import SCENARIO_STAGES

    document = container.model_settings.get()
    # 场景清单的唯一来源是 SCENARIO_STAGES；前端下拉从这里的元数据渲染。
    return {
        **document.model_dump(mode="json"),
        "scenarios": {
            name: {"stages": sorted(stages)}
            for name, stages in SCENARIO_STAGES.items()
        },
    }


@router.get("/models")
def models(container: Services):
    if container.coordinator is None:
        raise HTTPException(503, "Dispatcher is not configured")
    try:
        return container.coordinator.client.get_llm_models()
    except Exception:
        raise SettingsError("model_directory_unavailable", 502) from None


@router.post("/model-settings/apply")
def settings_apply(body: SettingsChange, container: Services):
    lock = (
        container.coordinator._admission_lock
        if container.coordinator
        else nullcontext()
    )
    with lock, container.model_settings.lock:
        directory = models(container)
        if body.agent_runtime.enabled:
            try:
                capabilities = container.coordinator.client.capabilities()
                capable = set(capabilities.agent_budget_worker_profiles) & set(
                    capabilities.live_tools_worker_profiles
                )
            except Exception:
                raise SettingsError(
                    "dispatcher_budget_capability_unavailable", 502
                ) from None
            if not capable:
                raise SettingsError("dispatcher_budget_capability_required", 409)
        return container.model_settings.apply(body, directory)


public_router = APIRouter(prefix="/api/llm", tags=["llm"])


@public_router.get("/models")
def public_models(container: Services):
    """供任务重试等普通页面选择模型；只暴露 ID 与名称，不包含网关或凭据。"""
    if container.coordinator is None:
        raise HTTPException(503, "Dispatcher is not configured")
    try:
        directory = container.coordinator.client.get_llm_models()
    except Exception:
        raise SettingsError("model_directory_unavailable", 502) from None
    return {
        "models": [
            {
                "llm_model_id": model.llm_model_id,
                "display_name": model.display_name,
                "available": getattr(model, "available", True),
            }
            for model in directory.models
        ]
    }
