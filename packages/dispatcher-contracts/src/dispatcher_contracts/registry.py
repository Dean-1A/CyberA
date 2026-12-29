"""模型注册表的单一协议；输入密钥不可作为响应序列化。"""

from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import ConfigDict, Field, SecretStr, field_validator, model_validator

from dispatcher_contracts.models import RuntimeKind, StrictModel

LlmIdentifier = Annotated[
    str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/~-]*$")
]
LlmApi = Literal["openai-responses", "openai-completions", "anthropic-messages"]
Thinking = Literal["off", "minimal", "low", "medium", "high", "xhigh", "max"]


def gateway_url(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        raise ValueError("gateway URL is invalid") from None
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "?" in value
        or "#" in value
        or any(c.isspace() or ord(c) < 32 for c in value)
    ):
        raise ValueError(
            "gateway URL must be HTTP(S) without credentials, query or fragment"
        )
    return value


class LlmKeyInput(StrictModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    key_id: LlmIdentifier
    display_name: str = Field(min_length=1, max_length=200)
    base_url: str = Field(min_length=1, max_length=2048)
    concurrency_limit: int = Field(ge=1, le=100000)
    enabled: bool = True
    api_key: SecretStr | None = Field(default=None, exclude=True, repr=False)

    _url = field_validator("base_url")(gateway_url)

    @field_validator("api_key")
    @classmethod
    def bounded_secret(cls, value):
        if (
            value is not None
            and not 1 <= len(value.get_secret_value().encode()) <= 4096
        ):
            raise ValueError("API key must contain 1..4096 bytes")
        return value


class LlmKeyView(StrictModel):
    key_id: LlmIdentifier
    display_name: str
    base_url: str
    concurrency_limit: int = Field(ge=1, le=100000)
    in_use: int = Field(ge=0)
    enabled: bool
    credential_version: int = Field(ge=1)


class LlmModelInput(StrictModel):
    model_id: LlmIdentifier
    display_name: str = Field(min_length=1, max_length=200)
    api: LlmApi
    context_window: int = Field(ge=1, le=4294967295)
    max_tokens: int = Field(ge=1, le=4294967295)
    thinking: Thinking
    enabled: bool = True

    @model_validator(mode="after")
    def output_within_context(self):
        if self.max_tokens > self.context_window:
            raise ValueError("max_tokens exceeds context_window")
        return self


class LlmModelView(StrictModel):
    model_id: LlmIdentifier
    display_name: str
    api: LlmApi
    context_window: int
    max_tokens: int
    thinking: Thinking
    enabled: bool
    model_revision: int = Field(ge=1)


class LlmBindingIdentity(StrictModel):
    key_id: LlmIdentifier
    model_id: LlmIdentifier


class LlmBindingInput(LlmBindingIdentity):
    upstream_model: str = Field(min_length=1, max_length=256)
    enabled: bool = True


class LlmBindingView(StrictModel):
    key_id: LlmIdentifier
    model_id: LlmIdentifier
    upstream_model: str
    enabled: bool
    binding_revision: int = Field(ge=1)


class LlmConfigChange(StrictModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    # 增量 upsert；遗漏项不删除。删除须显式指定，并先禁用、排空。
    delete_keys: list[LlmIdentifier] = Field(default_factory=list, max_length=1000)
    delete_models: list[LlmIdentifier] = Field(default_factory=list, max_length=1000)
    delete_bindings: list[LlmBindingIdentity] = Field(
        default_factory=list, max_length=5000
    )
    expected_version: int = Field(ge=0)
    keys: list[LlmKeyInput] = Field(default_factory=list, max_length=1000)
    models: list[LlmModelInput] = Field(default_factory=list, max_length=1000)
    bindings: list[LlmBindingInput] = Field(default_factory=list, max_length=5000)

    @model_validator(mode="after")
    def unique_identities(self):
        for identities in (
            [k.key_id for k in self.keys] + self.delete_keys,
            [m.model_id for m in self.models] + self.delete_models,
            [(b.key_id, b.model_id) for b in [*self.bindings, *self.delete_bindings]],
        ):
            if len(set(identities)) != len(identities):
                raise ValueError("duplicate configuration identity")
        if any(
            b.model_id in self.delete_models
            for b in [*self.bindings, *self.delete_bindings]
        ):
            raise ValueError("cannot change bindings of a deleted model")
        if any(
            b.key_id in self.delete_keys
            for b in [*self.bindings, *self.delete_bindings]
        ):
            raise ValueError("cannot change bindings of a deleted key")
        return self


class LlmConfigView(StrictModel):
    version: int = Field(ge=0)
    keys: list[LlmKeyView]
    models: list[LlmModelView]
    bindings: list[LlmBindingView]


class LlmConfigDifference(StrictModel):
    resource: Literal["key", "model", "binding"]
    key_id: LlmIdentifier | None = None
    model_id: LlmIdentifier | None = None
    changed_fields: list[str]
    requires_drain: bool


class LlmConfigPreview(StrictModel):
    version: int = Field(ge=0)
    applicable: bool
    changes: list[LlmConfigDifference]
    blockers: list[str]


class LlmRegistryStatus(StrictModel):
    version: int = Field(ge=0)
    loaded_version: int | None = Field(ge=0)
    ready: bool
    admission_paused: bool
    reason: str | None = None


class LlmConfigApplied(StrictModel):
    version: int = Field(ge=1)
    status: LlmRegistryStatus


class LlmLeaseView(StrictModel):
    run_id: LlmIdentifier
    attempt: int = Field(ge=1)
    key_id: LlmIdentifier
    model_id: LlmIdentifier
    upstream_model: str
    binding_revision: int = Field(ge=1)
    credential_version: int = Field(ge=1)
    state: Literal["reserved", "running", "releasing", "uncertain", "released"]
    lease_expires_at: datetime
    environment_id: LlmIdentifier | None
    created_at: datetime
    released_at: datetime | None


class LlmLeaseList(StrictModel):
    leases: list[LlmLeaseView]


class LlmModelDirectoryEntry(StrictModel):
    # 普通 client 仅见授权的 worker/runtime/model 组合，无 Key 或网关。
    llm_model_id: LlmIdentifier
    display_name: str
    api: LlmApi
    context_window: int
    max_tokens: int
    thinking: Thinking
    model_revision: int = Field(ge=1)
    worker_profile: str
    runtime_kind: RuntimeKind
    runtime_profile: str
    available: bool


class LlmModelDirectory(StrictModel):
    version: int = Field(ge=0)
    ready: bool
    models: list[LlmModelDirectoryEntry]
