from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from dispatcher_contracts.models import RuntimeKind
from dispatcher_contracts.registry import LlmApi, LlmIdentifier


class LlmCapacityBounds(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key_capacity: int = Field(ge=0)
    key_in_use: int = Field(ge=0)
    key_available: int = Field(ge=0)
    effective_capacity: int = Field(ge=0)
    effective_available: int = Field(ge=0)


class LlmProfileCapacity(LlmCapacityBounds):
    input_context_budget: int | None = Field(default=None, ge=0)
    worker_profile: str
    runtime_kind: RuntimeKind
    runtime_profile: str
    llm_model_id: LlmIdentifier
    api: LlmApi


class LlmModelCapacity(LlmCapacityBounds):
    llm_model_id: LlmIdentifier
    api: LlmApi


class LlmCapacity(LlmCapacityBounds):
    # 各维度可能共享 Key，不能把 profiles/models 的额度相加。
    config_version: int = Field(ge=0)
    ready: bool
    snapshot_at: datetime
    valid_until: datetime
    profiles: list[LlmProfileCapacity]
    models: list[LlmModelCapacity]
