"""Evidence-linked Investigation finding products."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse

from cyber_agent.api.dependencies import services
from cyber_agent.security.models import Severity
from cyber_agent.security.repository import require_product

router = APIRouter(prefix="/api/projects/{project_id}", tags=["security-products"])
Services = Annotated[Any, Depends(services)]


@router.get("/findings")
def findings(
    project_id: str,
    container: Services,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: Severity | None = None,
    threat_class: str | None = Query(None, max_length=128),
    asset_id: str | None = Query(None, max_length=128),
    fact_id: str | None = Query(None, max_length=128),
    intent_id: str | None = Query(None, max_length=128),
    query: str | None = Query(None, max_length=256),
):
    with container.database.connection() as conn:
        require_product(conn, project_id, "findings")
        from cyber_agent.scenarios.investigation.finding_queries import listing
        return listing(conn, project_id, limit=limit, offset=offset,
                       severity=severity,
                       threat_class=threat_class, asset_id=asset_id, fact_id=fact_id,
                       intent_id=intent_id, query=query)["items"]


@router.get("/findings/summary")
def investigation_findings_summary(
    project_id: str,
    container: Services,
    asset_id: str | None = Query(None, max_length=128),
    fact_id: str | None = Query(None, max_length=128),
    intent_id: str | None = Query(None, max_length=128),
    query: str | None = Query(None, max_length=256),
    severity: Severity | None = None,
):
    from cyber_agent.scenarios.investigation.finding_queries import listing

    with container.database.connection() as conn:
        result = listing(
            conn,
            project_id,
            limit=1,
            asset_id=asset_id,
            fact_id=fact_id,
            intent_id=intent_id,
            query=query,
            severity=severity,
        )
        return {"total": result["total"]}


@router.get("/findings/{finding_id}")
def finding_detail(project_id: str, finding_id: int, container: Services):
    with container.database.connection() as conn:
        require_product(conn, project_id, "findings")
        from cyber_agent.scenarios.investigation.findings import (
            detail as investigation_detail,
        )

        return investigation_detail(conn, project_id, finding_id)


@router.get("/findings/{finding_id}/occurrences")
def finding_occurrences(
    project_id: str,
    finding_id: int,
    container: Services,
    offset: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=50),
):
    from cyber_agent.scenarios.investigation.finding_queries import occurrences

    with container.database.connection() as conn:
        return occurrences(conn, project_id, finding_id, offset=offset, limit=limit)


@router.get("/findings/{finding_id}/report", response_class=PlainTextResponse)
def finding_report(project_id: str, finding_id: int, container: Services):
    with container.database.connection() as conn:
        finding = container.security.get_finding(conn, project_id, finding_id)
        return PlainTextResponse(
            finding.report,
            headers={
                "Content-Disposition": f'attachment; filename="finding-{finding_id}.md"',
                "X-Content-Type-Options": "nosniff",
            },
        )

