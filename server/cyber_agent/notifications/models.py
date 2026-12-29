"""Notification read model, independent of Project persistence and scenario imports."""

from datetime import datetime

from pydantic import BaseModel


class ProjectSummary(BaseModel):
    id: str
    title: str
    status: str
    created_at: datetime
    fact_count: int = 0
    intent_count: int = 0
    finding_count: int = 0
    finding_severities: dict[str, int] = {}
    high_finding_titles: list[str] = []
    execution_seconds: int | None = None
    failure_reason: str | None = None
