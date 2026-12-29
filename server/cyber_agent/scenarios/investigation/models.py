from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @field_validator("*")
    @classmethod
    def nonblank_strings(cls, value):
        if isinstance(value, str):
            if not value.strip():
                raise ValueError("text must not be blank")
            return value.strip()
        return value


# Model-facing schemas cap a claim at one sentence; details go to evidence.
# Stored Facts keep the general limit.
CLAIM_CHARS = 300
# A Step title is one line naming its direction.
STEP_TITLE_CHARS = 80


class FactInput(StrictModel):
    claim: str = Field(min_length=1, max_length=100_000)
    evidence: str | None = Field(default=None, max_length=1_000_000)
    artifacts: list[str] = Field(default_factory=list, max_length=16)
    # One Fact may state a finding that holds for a whole batch of endpoints.
    asset_ids: list[str] = Field(default_factory=list, max_length=100)
    observation_ids: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("claim", "evidence")
    @classmethod
    def strip_text(cls, value):
        if value is None:
            return None
        if not value.strip():
            raise ValueError("text must not be blank")
        return value.strip()


class Fact(FactInput):
    id: str
    created_at: datetime


class Goal(BaseModel):
    id: str
    description: str
    status: Literal["active", "achieved", "abandoned"]
    seed_facts: list[str] = Field(default_factory=list)
    achieved_via_intent_id: str | None = None
    achieved_at: datetime | None = None
    proposed_by: Literal["user", "ai"] = "user"
    created_at: datetime


class Intent(BaseModel):
    id: str
    created_by_run_id: str | None = None
    requires_browser: StrictBool | None = None
    from_facts: list[str]
    to: str | None = None
    produced: list[str] = Field(default_factory=list)
    description: str
    creator: str
    worker: str | None = None
    last_heartbeat_at: datetime | None = None
    created_at: datetime
    concluded_at: datetime | None = None


class Hint(BaseModel):
    id: str
    content: str
    creator: str
    created_at: datetime


class CreateHintRequest(StrictModel):
    content: str = Field(min_length=1, max_length=100_000)
    creator: str = Field(min_length=1, max_length=128)

    @field_validator("content", "creator")
    @classmethod
    def nonempty(cls, value):
        if not value.strip():
            raise ValueError("text must not be blank")
        return value.strip()


class CreateGoalRequest(StrictModel):
    description: str = Field(min_length=1, max_length=100_000)
    seed_facts: list[str] = Field(default_factory=list, max_length=100)
    proposed_by: Literal["user", "ai"] = "user"

    @field_validator("seed_facts")
    @classmethod
    def unique_sources(cls, value):
        if len(set(value)) != len(value) or any(not v.strip() for v in value):
            raise ValueError("source ids must be unique and nonempty")
        return value


class CreateIntentRequest(StrictModel):
    requires_browser: StrictBool | None = None
    from_facts: list[str] = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1, max_length=100_000)
    creator: str = Field(min_length=1, max_length=128)
    worker: str | None = Field(default=None, min_length=1, max_length=128)


class WorkerRequest(StrictModel):
    worker: str = Field(min_length=1, max_length=128)


class ConcludeRequest(WorkerRequest):
    fact: FactInput


class CompleteRequest(WorkerRequest):
    from_facts: list[str] = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1, max_length=100_000)


class ReopenRequest(StrictModel):
    creator: str = Field(min_length=1, max_length=128)
    fact: FactInput
