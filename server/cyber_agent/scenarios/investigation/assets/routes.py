from contextlib import contextmanager
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from cyber_agent.api.dependencies import services
from cyber_agent.core.projects.repository import get_project
from cyber_agent.scenarios.investigation import policy_engine
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import (
    coverage,
    coverage_queries,
    queries,
)
from cyber_agent.scenarios.investigation.assets import service as asset_service
from cyber_agent.scenarios.investigation.assets.models import (
    EXCLUSION_REASONS,
    AssetKind,
)

Services = Annotated[object, Depends(services)]


def require_asset_inventory(project_id: str, container: Services):
    with container.database.connection() as conn:
        get_project(conn, project_id).require_capability("asset_inventory")


router = APIRouter(
    prefix="/api/projects/{project_id}",
    tags=["investigation-assets"],
    dependencies=[Depends(require_asset_inventory)],
)


@router.get("/assets")
def assets(
    project_id: str,
    container: Services,
    kind: AssetKind | None = None,
    dimension: Literal[
        "root_domain", "subdomain", "ip", "service", "web_origin", "endpoint"
    ]
    | None = None,
    group_id: str | None = Query(None, max_length=128),
    query: str | None = Query(None, max_length=256),
    scope_status: Literal["unknown", "in_scope", "out_of_scope"] | None = None,
    cursor: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
):
    with container.database.connection() as conn:
        return queries.page(
            conn,
            project_id,
            kind=kind,
            dimension=dimension,
            group_id=group_id,
            query=query,
            scope_status=scope_status,
            cursor=cursor,
            limit=limit,
        )


@router.get("/assets/summary")
def asset_summary(project_id: str, container: Services):
    with container.database.connection() as conn:
        return queries.summary(conn, project_id)


@router.get("/assets/coverage")
def asset_coverage(project_id: str, container: Services):
    """Coverage aggregates for the human assets view (design §5, §9);
    asset_intel projects only."""
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("asset_intel")
        return coverage_queries.coverage(conn, project_id, risk=True)


@router.get("/assets/{asset_id}")
def asset_detail(project_id: str, asset_id: str, container: Services):
    with container.database.connection() as conn:
        return queries.detail(conn, project_id, asset_id)


@router.get("/coverage-ledger/assets")
def coverage_ledger_assets(
    project_id: str,
    container: Services,
    status: Literal["all", "verified", "excluded", "pending", "material"] = "all",
    risk: Literal["all", "recorded", "gaps"] = "all",
    query: str | None = Query(None, max_length=256),
    cursor: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
):
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("asset_intel")
        return queries.page(
            conn, project_id, query=query, cursor=cursor, limit=limit,
            coverage_status=status, with_summary=False, risk=risk,
        )


@router.get("/coverage-ledger")
def coverage_ledger(
    project_id: str,
    container: Services,
    cursor: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    query: str | None = Query(None, max_length=256),
    reason_code: Literal[EXCLUSION_REASONS] | None = None,
    asset_id: str | None = Query(None, max_length=128),
    intent_id: str | None = Query(None, max_length=128),
):
    with container.database.connection() as conn:
        get_project(conn, project_id).require_capability("asset_intel")
        return coverage.ledger_page(conn, project_id, cursor=cursor, limit=limit,
                                    query=query, reason_code=reason_code,
                                    asset_id=asset_id, intent_id=intent_id)


@router.get("/assets/{asset_id}/observations")
def asset_observations(
    project_id: str,
    asset_id: str,
    container: Services,
    cursor: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=50),
    observation_id: str | None = Query(None, max_length=128),
):
    with container.database.connection() as conn:
        return queries.observations(
            conn, project_id, asset_id, cursor=cursor, limit=limit,
            observation_id=observation_id,
        )


@router.get("/asset-graph")
def asset_graph(
    project_id: str,
    container: Services,
    center: str | None = Query(None, max_length=128),
    depth: int = Query(1, ge=1, le=3),
    limit: int = Query(200, ge=1, le=500),
):
    with container.database.connection() as conn:
        return queries.graph(conn, project_id, center=center, depth=depth, limit=limit)


@router.get("/intents/{intent_id}/assets")
def intent_assets(
    project_id: str,
    intent_id: str,
    container: Services,
    cursor: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
):
    with container.database.connection() as conn:
        repo.scope(conn, project_id)
        repo.record(conn, repo.intents, project_id, intent_id)
        return queries.page(
            conn, project_id, intent_id=intent_id, cursor=cursor, limit=limit
        )


@router.get("/facts/{fact_id}/assets")
def fact_assets(
    project_id: str,
    fact_id: str,
    container: Services,
    cursor: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
):
    with container.database.connection() as conn:
        repo.scope(conn, project_id)
        repo.record(conn, repo.facts, project_id, fact_id)
        return queries.page(
            conn, project_id, fact_id=fact_id, cursor=cursor, limit=limit
        )


class ScopeOverrideRequest(BaseModel):
    status: Literal["in_scope", "out_of_scope", "unknown"]
    reason: str = Field(min_length=1, max_length=2000)


@contextmanager
def _project_mutation(container, project_id: str):
    projects = getattr(container, "projects", None)
    if projects is not None:
        with projects.mutation(project_id, capability="asset_inventory") as (conn, _):
            yield conn
        return
    with container.database.transaction() as conn:
        yield conn


@router.put("/assets/{asset_id}/scope")
def override_asset_scope(
    project_id: str,
    asset_id: str,
    body: ScopeOverrideRequest,
    container: Services,
):
    """Manual scope adjustment with an audit trail (design §4.10).

    Human authority: writes membership.scope_status directly and records an
    asset_override declaration row so the change survives re-judgment audits.
    """
    from sqlalchemy import update as sql_update

    from cyber_agent.persistence import tables as t
    from cyber_agent.persistence.database import utc_now
    from cyber_agent.scenarios.investigation.assets import scope as asset_scope

    with _project_mutation(container, project_id) as conn:
        repo.scope(conn, project_id, lock=True)
        queries.require_assets(conn, project_id, [asset_id])
        conn.execute(
            sql_update(t.investigation_project_assets)
            .where(
                t.investigation_project_assets.c.project_id == project_id,
                t.investigation_project_assets.c.asset_id == asset_id,
            )
            .values(scope_status=body.status, last_seen_at=utc_now())
        )
        asset_scope.record_declaration(
            conn,
            project_id,
            "asset_override",
            # value column is VARCHAR(253): keep the audit marker bounded.
            f"{asset_id}:{body.status}:{body.reason[:100]}"[:253],
            "user",
        )
        asset_service.changed(conn, project_id)
    policy_engine.republish_gateway_policies(container.database)
    return {"asset_id": asset_id, "scope_status": body.status}
