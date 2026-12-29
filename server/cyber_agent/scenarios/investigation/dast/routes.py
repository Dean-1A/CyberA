"""DAST operator routes: bucket ledger (§4.8) and intercept rules (§4.10)."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from cyber_agent.api.dependencies import services
from cyber_agent.core.projects.models import ProjectType
from cyber_agent.core.projects.repository import get_project
from cyber_agent.scenarios.investigation import policy_engine
from cyber_agent.scenarios.investigation.assets import intel, intercept
from cyber_agent.scenarios.investigation.dast.adapter import shared_realm

router = APIRouter(prefix="/api/dast", tags=["dast"])
Services = Annotated[object, Depends(services)]


@router.get("/materials/{token}", include_in_schema=False)
def download_material(token: str, container: Services):
    from starlette.responses import FileResponse

    from cyber_agent.scenarios.investigation.dast.materials import owned_path

    with container.database.connection() as conn:
        path = owned_path(conn, token)
    return FileResponse(path, media_type="application/gzip", headers={
        "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"
    })


@router.get("/ledger")
def ledger(
    container: Services,
    realm: str | None = Query(None, max_length=128),
    project_id: str | None = Query(None, max_length=128),
):
    """Bucket-wide read-only ledger; humans only, never a model tool.

    realm defaults to the configured shared bucket; passing a project_id uses
    that project's bucket (must be a DAST project). Same namespace only.
    """
    with container.database.connection() as conn:
        if project_id:
            project = get_project(conn, project_id)
            if project.project_type is not ProjectType.DAST:
                raise HTTPException(409, "ledger requires a DAST project")
            bucket = intel._shared_realm(conn, project_id)
        else:
            bucket = realm or shared_realm()
        return intel.bucket_ledger(conn, bucket)


@router.get("/intercept-rules")
def list_intercept_rules(container: Services):
    with container.database.connection() as conn:
        return {"rules": intercept.load_rules(conn)}


class InterceptRuleRequest(BaseModel):
    kind: Literal["domain_suffix", "cidr"]
    value: str = Field(min_length=1, max_length=253)
    action: Literal["block", "allow"]
    note: str | None = Field(default=None, max_length=1024)


@router.put("/intercept-rules")
def put_intercept_rule(container: Services, body: InterceptRuleRequest):
    """Upsert one namespace-level rule; humans only, never a model tool."""
    with container.database.transaction() as conn:
        try:
            intercept.upsert_rule(conn, body.kind, body.value, body.action, body.note)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
    policy_engine.republish_gateway_policies(container.database)
    return {"saved": True, "kind": body.kind, "value": body.value, "action": body.action}



