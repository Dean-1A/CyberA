from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, computed_field

ProjectId = Annotated[str, Field(pattern=r"^proj_[a-f0-9]{32}$")]


class ProjectType(StrEnum):
    DAST = "dast"


class ProjectStatus(StrEnum):
    WAITING = "waiting"
    INITIALIZING = "initializing"
    ACTIVE = "active"
    VERIFYING = "verifying"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


RUNNING_PROJECT_STATUSES = frozenset(
    {ProjectStatus.INITIALIZING, ProjectStatus.ACTIVE, ProjectStatus.VERIFYING}
)
# Project admission slots. VERIFYING waits on people or dynamic verification
# and holds a slot only through its own pending Runs.
SLOT_PROJECT_STATUSES = frozenset({ProjectStatus.INITIALIZING, ProjectStatus.ACTIVE})
# Final states. Report Runs start only here: they share the investigation
# workspace, so no Execute may still be writing it (core.runs.repository).
FINISHED_PROJECT_STATUSES = frozenset(
    {ProjectStatus.COMPLETED, ProjectStatus.TIMED_OUT, ProjectStatus.FAILED}
)


# Opt-in project settings every investigation scene offers (both off until the
# project turns them on; scenarios.investigation.settings):
# - quiet_decide: Decide Quiet Mode holds routine Decide wakes while Execute
#   runs (fgs.scheduler.quiet_skip). Hints, new Findings and model recovery still
#   wake Decide at once (fgs.policy.QUIET_WAKE_TRIGGERS).
# - operator_questions: an attended project's Execute may ask its operator for
#   an OTP or a decision no tool can settle (ask_operator; questions live in
#   core.operator_requests).
INVESTIGATION_SETTINGS = ("quiet_decide", "operator_questions")

CAPABILITIES: dict[ProjectType, tuple[str, ...]] = {
    ProjectType.DAST: (
        "fact_graph",
        "approvals",
        "asset_inventory",
        "findings",
        "asset_intel",
        # Browser Steps share one project browser (requires_browser, manual
        # login, identity sessions); only DAST declares the need.
        "project_browser",
        # Runs reach targets through the recording egress gateway: Findings may
        # bind recorded exchanges that reports read back, and the project may
        # set active egress pacing (investigation.pacing).
        "recorded_egress",
        # Report Runs reuse the investigation workspace retained after the
        # project stops, and may write and run PoCs in it.
        "report_workspace",
        "report_reproduction",
        # Failed projects may resume their original session after model faults.
        "model_recovery",
        # Dual-track roadmap capabilities (per-project toggleable via capability_flags).
        "passive_ingestion",
        "passive_signals",
        "static_harvester",
        "harness_kit",
        "tier0_diff",
        "isolated_browser_contexts",
        "policy_enforcement",
        "token_budget",
        "primitive_graph",
        "hypothesis_tree",
        "oob_callbacks",
        "skeptic_verifier",
        "playbook_memory",
        *INVESTIGATION_SETTINGS,
    ),
}


class Project(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    id: ProjectId
    project_type: ProjectType
    title: str = Field(min_length=1, max_length=300)
    status: ProjectStatus
    preferred_worker: str | None = Field(
        default=None, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/~-]*$"
    )
    created_at: datetime
    updated_at: datetime
    queued_at: datetime | None = None
    started_at: datetime | None = None
    execution_seconds: int = Field(default=0, ge=0)

    def elapsed_execution_seconds(self, now: datetime) -> float:
        elapsed = self.execution_seconds
        if self.status in RUNNING_PROJECT_STATUSES:
            elapsed += max(0, (now - (self.started_at or self.created_at)).total_seconds())
        return elapsed

    @computed_field
    @property
    def capabilities(self) -> tuple[str, ...]:
        return CAPABILITIES[self.project_type]

    def require_type(self, expected: ProjectType) -> None:
        if self.project_type is not expected:
            raise ProjectTypeMismatch(f"project requires {expected.value}")

    def require_capability(self, capability: str) -> None:
        if capability not in self.capabilities:
            raise ProjectCapabilityUnavailable(
                f"project has no {capability} capability"
            )


def new_project_id() -> str:
    return f"proj_{uuid4().hex}"


class ProjectNotFound(LookupError):
    code = "project_not_found"


class ProjectTypeMismatch(ValueError):
    code = "project_type_mismatch"


class ProjectCapabilityUnavailable(ValueError):
    code = "project_capability_unavailable"
