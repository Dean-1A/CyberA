"""Public product models. No graph, source-code or Judge dependencies."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cyber_agent.core.projects.models import ProjectId

Severity = Literal["critical", "high", "medium", "low"]
# Proof-of-exploitation ladder: 1 error/timing/response difference, 2 structured
# manipulation, 3 real data extracted, 4 severe impact (admin credential, RCE).
PoeLevel = Literal[0, 1, 2, 3, 4]
VerificationStatus = Literal[
    "verified", "unverified", "blocked", "not_assessed", "false_positive"
]
# Lowest PoE a verified Finding needs (report_finding and bind_finding_traffic).
VERIFIED_MIN_POE = 3
CweId = Annotated[str, Field(pattern=r"^CWE-[1-9][0-9]{0,4}$")]
REPORT_MAX_BYTES = 2 * 1024 * 1024


def bounded_report(value: str) -> str:
    if len(value.encode("utf-8")) > REPORT_MAX_BYTES:
        raise ValueError("report exceeds 2 MiB")
    return value


class ProductModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FindingFields(ProductModel):
    finding_key: str = Field(min_length=1, max_length=512)
    title: str = Field(min_length=1, max_length=300)
    threat_class: str = Field(min_length=1, max_length=128)
    severity: Severity
    poe_level: PoeLevel = 0
    verification_status: VerificationStatus = "not_assessed"
    risk_summary: str | None = Field(default=None, max_length=2000)
    cwe_ids: list[CweId] = Field(default_factory=list, max_length=16)

    @field_validator("cwe_ids")
    @classmethod
    def unique_cwes(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("CWE identifiers must be unique")
        return value


class FindingInput(FindingFields):
    report: str
    _bounded = field_validator("report")(bounded_report)


class FindingSummary(FindingFields):
    id: int = Field(ge=1)
    project_id: ProjectId
    created_at: datetime
    updated_at: datetime


class Finding(FindingSummary):
    report: str
    _bounded = field_validator("report")(bounded_report)
