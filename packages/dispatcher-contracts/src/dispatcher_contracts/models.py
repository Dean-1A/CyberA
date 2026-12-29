from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    field_validator,
    model_serializer,
    model_validator,
)

Identifier = Annotated[
    str,
    Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/~-]*$"),
]
Sha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RuntimeKind(StrEnum):
    DOCKER = "docker"


class EnvironmentState(StrEnum):
    CREATING = "creating"
    ACTIVE = "active"
    STOPPED = "stopped"
    DESTROYED = "destroyed"
    ERROR = "error"


class RunStatus(StrEnum):
    QUEUED = "queued"
    PROVISIONING = "provisioning"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    RESULT_PENDING_ACK = "result_pending_ack"
    YIELDED = "yielded"
    RETRY_WAIT = "retry_wait"
    CANCELLED = "cancelled"
    FAILED = "failed"
    SUCCEEDED = "succeeded"


class AttemptStatus(StrEnum):
    LEASED = "leased"
    PROVISIONING = "provisioning"
    RUNNING = "running"
    EXPIRED = "expired"
    YIELDED = "yielded"
    CANCELLED = "cancelled"
    FAILED = "failed"
    SUCCEEDED = "succeeded"


TERMINAL_RUN_STATUSES = frozenset(
    {RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED, RunStatus.YIELDED}
)


class YieldReason(StrEnum):
    TIME_BUDGET = "time_budget"
    MAX_TURNS = "max_turns"
    PLANNER_STOP = "planner_stop"
    PLANNER_CHECKPOINT = "planner_checkpoint"


class AgentBudget(StrictModel):
    # null is explicitly unlimited, never replaced with a default.
    max_seconds: int | None = Field(default=None, strict=True, ge=1, le=86_400)
    max_turns: int | None = Field(default=None, strict=True, ge=1, le=100_000)


class BudgetUsage(StrictModel):
    limits: AgentBudget = Field(default_factory=AgentBudget)
    turns_completed: int = Field(default=0, strict=True, ge=0)
    elapsed_seconds: float = Field(default=0, ge=0, allow_inf_nan=False)
    yield_reason: YieldReason | None = None
    settlement: bool = False


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    CONSUMED = "consumed"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class ArchiveWorkspaceSpec(StrictModel):
    identity: str = Field(min_length=1, max_length=2048)
    source_url: HttpUrl | None = None
    revision: str | None = Field(default=None, max_length=256)



class RuntimeSpec(StrictModel):
    kind: RuntimeKind
    profile: Identifier
    environment_key: str = Field(min_length=1, max_length=1024)
    workspace: ArchiveWorkspaceSpec | None = None


class PromptSpec(StrictModel):
    text: str = Field(min_length=1, max_length=2_000_000)
    agents_md: str | None = Field(default=None, min_length=1, max_length=131_072)

    @model_serializer(mode="wrap")
    def serialize_prompt(self, handler):
        payload = handler(self)
        if self.agents_md is None:
            # Preserve historical Run payloads and their canonical hashes.
            payload.pop("agents_md", None)
        return payload


class ResultToolSpec(StrictModel):
    name: Identifier
    description: str = Field(default="", max_length=4096)
    input_schema: dict[str, Any]


class RetryPolicy(StrictModel):
    max_attempts: int = Field(default=2, ge=1, le=10)
    retry_backoff_seconds: int = Field(default=5, ge=0, le=3600)


def _canonical_http_origin(raw: str) -> str:
    from urllib.parse import urlsplit

    from pydantic import HttpUrl

    url = urlsplit(raw)
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username
        or url.password
        or url.query
        or url.fragment
        or url.path not in {"", "/"}
    ):
        raise ValueError("identity site must be an HTTP origin")
    return str(HttpUrl(raw)).rstrip("/")


class IdentitySessions(StrictModel):
    site: str = Field(min_length=1, max_length=2048)
    sites: list[str] = Field(default_factory=list, max_length=32)
    accounts: list[Literal["A", "B"]] = Field(default_factory=list, max_length=2)

    @model_validator(mode="after")
    def valid_site(self):
        self.site = _canonical_http_origin(self.site)
        seen: list[str] = []
        for candidate in self.sites:
            normalized = _canonical_http_origin(candidate)
            if normalized not in seen:
                seen.append(normalized)
        if not seen:
            seen = [self.site]
        elif self.site not in seen:
            seen = [self.site, *seen]
        if len(seen) > 32:
            raise ValueError("at most 32 identity sites are allowed")
        self.sites = seen
        if self.accounts not in [[], ["A"], ["B"], ["A", "B"]]:
            raise ValueError("identity accounts must follow the project account mode")
        return self

    @model_serializer(mode="wrap")
    def serialize_identity_sessions(self, handler):
        payload = handler(self)
        if self.sites == [self.site]:
            # Single-origin policies omit `sites` to preserve historical RunSpec hashes.
            payload.pop("sites", None)
        return payload


class ExecutionPolicy(StrictModel):
    timeout_seconds: int | None = Field(default=None, ge=1, le=86_400)
    idle_timeout_seconds: int | None = Field(default=None, ge=30, le=7200)
    # Must exceed the probe's own urlopen timeout (30s) so the probe reports
    # its failure itself instead of being killed into unclassifiable silence.
    healthcheck_timeout_seconds: int = Field(default=45, ge=1, le=300)
    lease_seconds: int = Field(default=120, ge=15, le=600)
    retry: RetryPolicy = Field(default_factory=RetryPolicy)
    agent_budget: AgentBudget | None = None
    settlement: bool = False
    # None is historical; explicit "none" grants no project live-page lease.
    # Isolated identity capabilities, if present, are granted separately.
    browser_access: Literal["none", "project"] | None = None
    identity_sessions: IdentitySessions | None = None

    @model_serializer(mode="wrap")
    def serialize_policy(self, handler):
        payload = handler(self)
        if self.agent_budget is None:
            payload.pop("agent_budget", None)
        if not self.settlement:
            payload.pop("settlement", None)
        if self.identity_sessions is None:
            payload.pop("identity_sessions", None)
        if self.browser_access is None:
            payload.pop("browser_access", None)
        return payload

    @model_validator(mode="after")
    def hard_timeout_allows_budget(self):
        if self.identity_sessions is not None and self.browser_access is None:
            raise ValueError("identity sessions require an explicit browser access policy")
        if (
            self.agent_budget
            and self.agent_budget.max_seconds is not None
            and self.timeout_seconds is not None
            and self.timeout_seconds <= self.agent_budget.max_seconds
        ):
            raise ValueError("hard timeout must exceed the Agent time budget")
        return self


class CorrelationMetadata(StrictModel):
    project_id: str = Field(min_length=1, max_length=256)
    scenario: str = Field(min_length=1, max_length=128)
    work_item_id: str | None = Field(default=None, max_length=256)
    task_kind: str | None = Field(default=None, max_length=128)
    parent_run_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("labels")
    @classmethod
    def bounded_labels(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 32:
            raise ValueError("at most 32 correlation labels are allowed")
        if any(len(key) > 64 or len(item) > 256 for key, item in value.items()):
            raise ValueError("correlation label is too long")
        return value


class AgentRunSpecV1(StrictModel):
    schema_version: Literal["agent-run.v1"] = "agent-run.v1"
    run_id: Identifier
    correlation: CorrelationMetadata
    worker_profile: Identifier
    llm_model_id: Annotated[Identifier, Field(max_length=128)] | None = None
    runtime: RuntimeSpec
    prompt: PromptSpec
    result_tools: list[ResultToolSpec] = Field(min_length=1, max_length=16)
    # Bound transport size; scenario builders select the role's actual tool set.
    live_tools: list[ResultToolSpec] = Field(default_factory=list, max_length=32)
    approval_profile: Identifier | None = None
    # Ordered model-center pool for the approval classifier; tried in order.
    approval_model_ids: list[Annotated[Identifier, Field(max_length=128)]] = Field(
        default_factory=list, max_length=8
    )
    resume_session_from: Identifier | None = None
    execution: ExecutionPolicy = Field(default_factory=ExecutionPolicy)

    @model_serializer(mode="wrap")
    def serialize_spec(self, handler):
        payload = handler(self)
        if self.llm_model_id is None:
            payload.pop("llm_model_id", None)
        if not self.approval_model_ids:
            payload.pop("approval_model_ids", None)
        if not self.live_tools:
            payload.pop("live_tools", None)
        return payload

    @model_validator(mode="after")
    def resume_is_not_self(self) -> AgentRunSpecV1:
        names = [tool.name for tool in self.result_tools + self.live_tools]
        if len(names) != len(set(names)):
            raise ValueError("live and final tool names must be unique")
        if self.approval_model_ids and not self.approval_profile:
            raise ValueError("approval models require an approval profile")
        if len(self.approval_model_ids) != len(set(self.approval_model_ids)):
            raise ValueError("approval models must be unique")
        if self.resume_session_from == self.run_id:
            raise ValueError("resume_session_from cannot refer to the same run")
        return self

    @field_validator("result_tools")
    @classmethod
    def unique_tools(cls, value: list[ResultToolSpec]) -> list[ResultToolSpec]:
        names = [item.name for item in value]
        if len(names) != len(set(names)):
            raise ValueError("result tool names must be unique")
        return value

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        correlation: CorrelationMetadata,
        worker_profile: str,
        runtime: RuntimeSpec,
        prompt: str | PromptSpec,
        result_tools: list[ResultToolSpec],
        **kwargs: Any,
    ) -> AgentRunSpecV1:
        if isinstance(prompt, str):
            prompt = PromptSpec(text=prompt)
        return cls(
            run_id=run_id,
            correlation=correlation,
            worker_profile=worker_profile,
            runtime=runtime,
            prompt=prompt,
            result_tools=result_tools,
            **kwargs,
        )


class CreateRunRequest(StrictModel):
    spec: AgentRunSpecV1


class GetRunsRequest(StrictModel):
    run_ids: list[Identifier] = Field(min_length=1, max_length=500)

    @field_validator("run_ids")
    @classmethod
    def unique_run_ids(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("run_ids must be unique")
        return value


class RunAttempt(StrictModel):
    attempt: int = Field(ge=1)
    status: AttemptStatus
    worker_replica: str | None = None
    environment_id: str | None = None
    session_id: str | None = None
    lease_expires_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error_code: str | None = None
    error_detail: str | None = None
    budget: BudgetUsage | None = None


class ExecutionEnvironment(StrictModel):
    id: Identifier
    client_id: Identifier
    runtime_kind: RuntimeKind
    runtime_profile: Identifier
    state: EnvironmentState
    external_id: str | None = None
    spec_sha256: Sha256
    links: dict[str, str] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    last_used_at: datetime


class RunUsage(StrictModel):
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cache_read_tokens: int = Field(default=0, ge=0)
    cache_write_tokens: int = Field(default=0, ge=0)
    cache_hit_rate: float | None = Field(default=None, ge=0, le=1)


class Run(StrictModel):
    # Includes pre-attempt failures (e.g. every frozen binding exhausted).
    error_code: str | None = None
    error_detail: str | None = None
    input_context_budget: int | None = Field(default=None, ge=0)
    id: Identifier
    client_id: Identifier
    status: RunStatus
    spec_sha256: Sha256
    correlation: CorrelationMetadata | None = None
    worker_profile: Identifier | None = None
    llm_model_id: Annotated[Identifier, Field(max_length=128)] | None = None
    model: str | None = Field(default=None, max_length=256)
    attempts: list[RunAttempt] = Field(default_factory=list)
    event_count: int = Field(default=0, ge=0)
    resumed_from_session: bool = False
    # None when the Run has no project browser access; true only after every
    # acquired browser lease is released.
    browser_released: bool | None = None
    resume_session_id: str | None = Field(default=None, max_length=256)
    usage: RunUsage = Field(default_factory=RunUsage)
    budget: BudgetUsage | None = None
    created_at: datetime
    updated_at: datetime
    finished_at: datetime | None = None

    @model_serializer(mode="wrap")
    def serialize_run(self, handler):
        payload = handler(self)
        if self.browser_released is None:
            payload.pop("browser_released", None)
        return payload


class Capabilities(StrictModel):
    service_version: str
    runtime_profiles: list[Identifier]
    worker_profiles: list[Identifier]
    approval_profiles: list[Identifier]
    approval_worker_profiles: list[Identifier]
    agent_budget_worker_profiles: list[Identifier] = Field(default_factory=list)
    live_tools_worker_profiles: list[Identifier] = Field(default_factory=list)
    # Runtime profiles whose container runs the persistent project browser
    # service. None means the Dispatcher predates this field (unknown).
    browser_service_runtime_profiles: list[Identifier] | None = None
    schema_versions: list[Literal["agent-run.v1"]] = Field(
        default_factory=lambda: ["agent-run.v1"]
    )


class RunEvent(StrictModel):
    seq: int = Field(ge=0)
    kind: Literal[
        "status",
        "think",
        "tool_use",
        "tool_result",
        "phase",
        "agent_status",
        "session_resumed",
        "approval_request",
        "approval_decision",
        "approval_consumed",
        "warning",
        "error",
    ]
    content: str = Field(default="", max_length=32_000)
    tool_name: str | None = Field(default=None, max_length=256)
    model: str | None = Field(default=None, max_length=256)
    agent_id: str | None = Field(default=None, max_length=256)
    parent_id: str | None = Field(default=None, max_length=256)
    call_id: str | None = Field(default=None, max_length=256)
    usage: RunUsage | None = None
    turn_index: int | None = Field(default=None, strict=True, ge=1)
    is_error: bool = False
    recorded_at: datetime


class LiveToolCall(StrictModel):
    attempt: int = Field(strict=True, ge=1)
    tool_call_id: Identifier
    tool_name: Identifier
    arguments: dict[str, Any]

    @field_validator("arguments")
    @classmethod
    def bounded_arguments(cls, value):
        import json

        if (
            len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode())
            > 160_000
        ):
            raise ValueError("tool arguments exceed 160 KiB")
        return value


class LiveToolInvocation(LiveToolCall):
    run_id: Identifier
    correlation: CorrelationMetadata


class ResultSubmission(StrictModel):
    tool_name: Identifier
    arguments: dict[str, Any]


class ResultCallback(StrictModel):
    callback_version: Literal["dispatcher-result.v1"] = "dispatcher-result.v1"
    delivery_id: Identifier
    run_id: Identifier
    correlation: CorrelationMetadata
    attempt: int = Field(ge=1)
    submission_id: Identifier
    payload_sha256: Sha256
    result: ResultSubmission


class ResultPreflight(StrictModel):
    """A result tool call checked by the Server before the Agent is told to stop.

    The answer is a CallbackAck; nothing is stored. The later ResultCallback is
    still checked again and is the one that decides.
    """

    run_id: Identifier
    correlation: CorrelationMetadata
    attempt: int = Field(ge=1)
    result: ResultSubmission


class CallbackAck(StrictModel):
    accepted: bool
    repairable: bool = False
    message: str = Field(default="", max_length=4000)

    @model_validator(mode="after")
    def repair_requires_rejection(self) -> CallbackAck:
        if self.accepted and self.repairable:
            raise ValueError("an accepted callback cannot require repair")
        return self


class CancelRunRequest(StrictModel):
    reason: str = Field(min_length=1, max_length=1000)
    environment_action: Literal["retain", "stop", "destroy"] = "stop"
    expected_attempt: int | None = Field(default=None, ge=1, strict=True)
    # Reserve a terminal record if creation never reached Dispatcher.
    spec: AgentRunSpecV1 | None = None


class ApprovalClassificationRequest(StrictModel):
    tool: str = Field(min_length=1, max_length=128)
    command: str = Field(min_length=1, max_length=8192)


class ApprovalClassification(StrictModel):
    external: bool
    reason: str = Field(min_length=1, max_length=1024)
    # Human approval is required when the command may modify data or state.
    # Defaults to true so older analysts/missing fields stay conservative.
    requires_approval: bool = True


class CreateApprovalRequest(ApprovalClassificationRequest):
    tool_call_id: Identifier
    rationale: str = Field(default="", max_length=4096)
    audit_reason: str = Field(default="", max_length=1024)


class Approval(StrictModel):
    id: Identifier
    run_id: Identifier
    attempt: int = Field(ge=1)
    tool: str
    command: str
    rationale: str = ""
    audit_reason: str = ""
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    consumed_at: datetime | None = None
    note: str = ""


class ApprovalDecisionRequest(StrictModel):
    approved: bool
    note: str = Field(default="", max_length=2048)
    decided_by: str = Field(min_length=1, max_length=256)
