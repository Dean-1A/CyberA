"""Global asset ledger HTTP view."""

from typing import Annotated

from fastapi import APIRouter, Depends

from cyber_agent.api.dependencies import services
from cyber_agent.scenarios.investigation.assets.ledger import asset_ledger

Services = Annotated[object, Depends(services)]
router = APIRouter(prefix="/api/asset-ledger", tags=["asset-ledger"])


@router.get("")
def ledger(container: Services):
    return asset_ledger(container.database)
