from typing import Literal

from pydantic import Field, field_validator, model_validator

from cyber_agent.scenarios.investigation.models import StrictModel

AssetKind = Literal["domain", "ip", "service", "web_origin", "endpoint"]
OBSERVATION_CONDITION_FIELDS = (
    "actor", "account_slot", "object_owner", "method", "normal_control", "context_ref",
)


class ObservationArgumentsError(ValueError):
    """An observation identity could not be normalized; no business write ran."""


class ParameterInput(StrictModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[\w.\[\]-]+$")
    location: Literal["path", "query", "header", "body", "cookie"]
    path: str | None = Field(default=None, max_length=256)
    param_type: str | None = Field(default=None, max_length=32)
    format_hint: str | None = Field(default=None, max_length=64)
    sample_shape: str | None = Field(default=None, max_length=128)


class MaterialRef(StrictModel):
    path: str = Field(min_length=1, max_length=512)
    symbol: str | None = Field(default=None, min_length=1, max_length=256)
    evidence_id: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("path", "symbol", "evidence_id")
    @classmethod
    def clean_nonblank(cls, value):
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("material_ref fields must be nonblank")
        return cleaned


class ObservationInput(StrictModel):
    client_ref: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
    kind: AssetKind
    target: str = Field(min_length=1, max_length=2048)
    basis: Literal["live_probe", "static_material"] = "live_probe"
    material_ref: MaterialRef | None = None
    method: str | None = Field(default=None, pattern=r"^[A-Za-z]{1,16}$")
    port: int | None = Field(default=None, ge=1, le=65535, strict=True)
    transport: Literal["tcp", "udp"] | None = None
    route_kind: Literal["exact", "declared_template"] = "exact"
    root_domain: str | None = Field(default=None, max_length=253)
    resolved_ip: str | None = Field(
        default=None, max_length=45, pattern=r"^[0-9a-fA-F:.]+$"
    )
    status_code: int | None = Field(default=None, ge=100, le=599, strict=True)
    page_title: str | None = Field(default=None, max_length=300)
    content_length: int | None = Field(default=None, ge=0, le=10_000_000_000, strict=True)
    technologies: list[str] = Field(
        default_factory=list, max_length=16
    )
    # One-line purpose of the asset so long inventories stay scannable.
    descriptor: str | None = Field(default=None, min_length=1, max_length=100)
    summary: str = Field(min_length=1, max_length=2000)
    actor: str | None = Field(default=None, min_length=1, max_length=200)
    account_slot: Literal["A", "B"] | None = None
    object_owner: str | None = Field(default=None, min_length=1, max_length=200)
    normal_control: str | None = Field(default=None, min_length=1, max_length=1000)
    context_ref: list[str] | None = Field(default=None, max_length=16)
    parameters: list[ParameterInput] = Field(default_factory=list, max_length=32)

    @field_validator("context_ref")
    @classmethod
    def observation_references(cls, value):
        if value is not None and (
            len(value) != len(set(value))
            or any(not item.strip() or len(item) > 128 for item in value)
        ):
            raise ValueError("context_ref needs unique observation IDs of 1 to 128 characters")
        return value

    @model_validator(mode="after")
    def kind_fields(self):
        if self.kind == "endpoint":
            if (
                self.method is None
                or self.port is not None
                or self.transport is not None
            ):
                raise ValueError(
                    "endpoint needs a method and absolute URL, not port/transport"
                )
        elif self.kind == "service":
            if self.port is None or self.transport is None or self.method is not None:
                raise ValueError("service needs host, port and transport, not method")
        elif any(
            value is not None for value in (self.method, self.port, self.transport)
        ):
            raise ValueError("method/port/transport do not apply to this asset kind")
        if self.kind != "endpoint" and (self.parameters or self.route_kind != "exact"):
            raise ValueError("parameters and route_kind only apply to endpoints")
        if self.basis == "static_material" and any(
            value is not None
            for value in (
                self.status_code,
                self.page_title,
                self.content_length,
                self.resolved_ip,
                self.actor,
                self.account_slot,
                self.object_owner,
                self.normal_control,
            )
        ):
            raise ValueError(
                "static_material observations cannot carry live response or runtime identity fields"
            )
        return self


# Batches carry scanner output in the hundreds or thousands.
BATCH_LIMIT = 100


class RecordObservations(StrictModel):
    observations: list[ObservationInput] = Field(min_length=1, max_length=BATCH_LIMIT)

    @model_validator(mode="after")
    def distinct_refs(self):
        refs = [item.client_ref for item in self.observations]
        if len(set(refs)) != len(refs):
            raise ValueError("client_ref must be unique within the batch")
        return self


EXCLUSION_REASONS = (
    "recon_only",
    "requires_credential_unavailable",
    "out_of_scope_pivot",
    "duplicate_of_asset",
    "no_attack_surface",
    "dead_upstream",
    "waf_blocked",
)


class ExclusionInput(StrictModel):
    asset_id: str = Field(min_length=1, max_length=128)
    reason_code: Literal[EXCLUSION_REASONS]
    # Why this asset needs no further testing, in the operator's terms.
    rationale: str = Field(min_length=1, max_length=4000)
    # The condition under which this exclusion should be revisited.
    retest_when: str = Field(min_length=1, max_length=1000)

    @field_validator("rationale", "retest_when")
    @classmethod
    def nonblank_text(cls, value):
        if not value.strip():
            raise ValueError("exclusion rationale and retest_when must be nonblank")
        return value.strip()


class RecordExclusions(StrictModel):
    exclusions: list[ExclusionInput] = Field(min_length=1, max_length=BATCH_LIMIT)

    @field_validator("exclusions")
    @classmethod
    def unique_assets(cls, value):
        ids = [item.asset_id for item in value]
        if len(set(ids)) != len(ids):
            raise ValueError("asset_id must be unique within the batch")
        return value


# A ledger of which risk class was examined on a surface, negative results
# included, so an absent finding is never read as a clean target.
RISK_AREAS = (
    "injection",
    "access_control",
    "authn",
    "ssrf",
    "file_upload",
    "xss",
    "csrf",
    "open_redirect",
    "info_disclosure",
    "business_logic",
    "deserialization",
    "path_traversal",
    "crypto_weakness",
    "memory_corruption",
)
RISK_OUTCOMES = (
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_followup",
)


class RiskCoverageInput(StrictModel):
    asset_id: str = Field(min_length=1, max_length=128)
    risk_area: Literal[RISK_AREAS]
    outcome: Literal[RISK_OUTCOMES]
    # Evidence of the test (a fact / observation / traffic id); expected for
    # no_issue_found so the negative rests on something.
    evidence: str | None = Field(default=None, max_length=256)
    # Why this surface is ruled_out or not_applicable, in the operator's terms.
    reason: str | None = Field(default=None, max_length=2000)

    @field_validator("evidence", "reason")
    @classmethod
    def strip_text(cls, value):
        if value is None:
            return None
        value = value.strip()
        return value or None


class RecordRiskCoverage(StrictModel):
    entries: list[RiskCoverageInput] = Field(min_length=1, max_length=20)

    @field_validator("entries")
    @classmethod
    def unique_pairs(cls, value):
        pairs = [(item.asset_id, item.risk_area) for item in value]
        if len(set(pairs)) != len(pairs):
            raise ValueError("(asset_id, risk_area) must be unique within the batch")
        return value


class AssetContext(StrictModel):
    view: Literal["assets", "findings", "coverage", "intelligence", "history"] = "assets"
    asset_id: str | None = Field(default=None, max_length=128)
    intent_id: str | None = Field(default=None, max_length=128)
    kind: AssetKind | None = None
    view_version: str | None = Field(default=None, max_length=64)
    observation_id: str | None = Field(default=None, max_length=128)
    offset: int = Field(default=0, ge=0)
    chars: int = Field(default=4096, ge=1, le=12000)
    cursor: int = Field(default=0, ge=0)
    limit: int = Field(default=20, ge=1, le=50)


class DastFindingContext(AssetContext):
    finding_id: int | None = Field(default=None, ge=1)
    offset: int = Field(default=0, ge=0)
    chars: int = Field(default=4096, ge=1, le=12000)


class ScopeEntry(StrictModel):
    kind: Literal["domain_suffix", "cidr"]
    value: str = Field(min_length=1, max_length=253)


class DeclareScope(StrictModel):
    """Agent scope declaration: authorization edge plus
    coverage denominator, always with a reason for the audit trail."""

    entries: list[ScopeEntry] = Field(min_length=1, max_length=16)
    reason: str = Field(min_length=1, max_length=2000)
