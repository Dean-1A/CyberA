"""Sanitized model-request failures; never contains credentials or request payloads."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from dispatcher_contracts.models import StrictModel


class ModelFault(StrictModel):
    kind: Literal["quota_exhausted", "access_or_auth_error", "transient_error", "unknown"]
    source: Literal["healthcheck", "model_request"]
    http_status: int | None = Field(default=None, ge=100, le=599)
    upstream_code: str | None = Field(default=None, max_length=256)
    message: str = Field(min_length=1, max_length=4096)
    retry_after: str | None = Field(default=None, max_length=128)


class BindingFaultView(StrictModel):
    key_id: str
    model_id: str
    binding_revision: int
    credential_version: int
    state_revision: int
    state: Literal["quota_exhausted", "available"]
    fault: ModelFault
    run_id: str
    attempt: int
    created_at: datetime
    updated_at: datetime
    cleared_at: datetime | None = None


class BindingFaultList(StrictModel):
    bindings: list[BindingFaultView]


class ClearBindingFault(StrictModel):
    key_id: str = Field(min_length=1, max_length=128)
    model_id: str = Field(min_length=1, max_length=128)
    expected_revision: int = Field(ge=1)
