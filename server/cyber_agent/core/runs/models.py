from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal

from dispatcher_contracts import (
    AgentRunSpecV1,
    ResultSubmission,
    RunStatus,
    canonical_sha256,
)
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from cyber_agent.core.projects.models import ProjectId, ProjectType

LocalRunStatus = RunStatus | Literal["create_error", "result_committing"]
TERMINAL_STATUSES = frozenset({"succeeded", "failed", "cancelled", "yielded"})
PENDING_STATUSES = frozenset(
    {status.value for status in RunStatus} - TERMINAL_STATUSES
) | {"create_error", "result_committing"}


class RunDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    spec: AgentRunSpecV1
    work_ref: str | None = Field(default=None, max_length=512)
    context: dict[str, Any] = Field(default_factory=dict)

    @field_validator("context")
    @classmethod
    def bounded_context(cls, value: dict[str, Any]) -> dict[str, Any]:
        if (
            len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode())
            > 262_144
        ):
            raise ValueError("business Run context exceeds 256 KiB")
        return value


class ProjectRun(RunDraft):
    run_id: str
    project_id: ProjectId
    scenario: ProjectType
    task_kind: str
    worker_profile: str
    status: LocalRunStatus
    spec_sha256: str
    submission_id: str | None = None
    payload_hash: str | None = None
    result: ResultSubmission | None = None
    environment_id: str | None = None
    event_count: int = Field(default=0, ge=0)
    error_detail: str | None = None
    created_at: datetime
    updated_at: datetime
    finished_at: datetime | None = None

    @property
    def llm_model_id(self) -> str | None:
        return self.spec.llm_model_id

    @model_validator(mode="after")
    def frozen_identity(self) -> ProjectRun:
        if (
            self.run_id != self.spec.run_id
            or self.project_id != self.spec.correlation.project_id
            or self.scenario.value != self.spec.correlation.scenario
            or self.task_kind != self.spec.correlation.task_kind
            or self.worker_profile != self.spec.worker_profile
            or self.spec_sha256 != canonical_sha256(self.spec)
        ):
            raise ValueError("persisted Run identity does not match its immutable spec")
        if self.status == "result_committing" and not (
            self.result and self.submission_id and self.payload_hash
        ):
            raise ValueError(
                "result_committing requires durable submission content and identity"
            )
        if self.result is not None and self.payload_hash != canonical_sha256(
            self.result
        ):
            raise ValueError("persisted result hash does not match its content")
        return self
