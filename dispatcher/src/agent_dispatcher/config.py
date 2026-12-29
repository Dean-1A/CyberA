from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from dispatcher_contracts import RuntimeKind
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    model_validator,
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class CallbackConfig(StrictModel):
    base_url: str = Field(min_length=1, max_length=2048)
    token: SecretStr
    timeout_seconds: float = Field(default=15, gt=0, le=300)
    # Synchronous check of a result tool call before the Agent is told to stop,
    # relative to base_url like /result and /tool; the body is ResultPreflight.
    # null disables the check; results are then recorded unchecked as before.
    result_preflight_path: str | None = Field(
        default="/result-preflight", min_length=1, max_length=512
    )
    # Kept short: an unreachable owner must not hold the Agent's tool call.
    result_preflight_timeout_seconds: float = Field(default=10, gt=0, le=60)


class ClientConfig(StrictModel):
    token: SecretStr
    callbacks: dict[str, CallbackConfig] = Field(default_factory=dict)
    worker_profiles: list[str] | None = None
    runtime_profiles: list[str] | None = None
    llm_models: list[str] | None = None


class EgressProxyConfig(StrictModel):
    """Explicit egress proxy (the recording gateway), injected as environment.

    Tools then use the proxy and trust its MITM CA without per-call flags.
    Control-plane and LLM hosts go direct through NO_PROXY.
    """

    url: str = Field(pattern=r"^http://[^/@\s]+:\d+$", max_length=512)
    # System bundle that the worker image's trust step extends with the proxy CA;
    # it keeps public roots, so NO_PROXY hosts still verify.
    ca_bundle: str = Field(default="/etc/ssl/certs/ca-certificates.crt", pattern=r"^/")
    # The proxy's public CA alone; Node appends it to its built-in roots.
    ca_cert: str = Field(default="/run/cyber-agent-proxy/ca.crt", pattern=r"^/")
    # Extra hosts reached directly, besides the ones the Dispatcher derives.
    no_proxy: list[str] = Field(default_factory=list, max_length=64)


class RuntimeProfileConfig(StrictModel):
    backend: Literal[RuntimeKind.DOCKER]
    egress_policy: Literal["restricted", "target"] = "restricted"
    image: str | None = None
    network_mode: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    egress_proxy: EgressProxyConfig | None = None
    setup_commands: list[str] = Field(default_factory=list, max_length=16)
    skills: list[str] = Field(default_factory=list, max_length=32)
    options: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def backend_shape(self) -> RuntimeProfileConfig:
        if not self.image:
            raise ValueError("Docker runtime profiles require image")
        if self.egress_proxy is not None:
            from agent_dispatcher.runtimes.docker.egress import PROXY_ENV

            if self.egress_policy != "target":
                raise ValueError("egress_proxy requires egress_policy: target")
            if overlap := sorted(PROXY_ENV & self.env.keys()):
                raise ValueError(f"egress_proxy owns these env names: {', '.join(overlap)}")
        return self


class DockerBackendConfig(StrictModel):
    base_url: str | None = None
    api_version: str | None = None
    # Shared with the recording egress gateway: Worker IP -> project, LLM hosts.
    traffic_control_file: str | None = Field(default=None, min_length=1, max_length=4096)


LLM_ENV = {
    "PI_API_KEY",
    "PI_BASE_URL",
    "PI_API",
    "PI_MODEL",
    "PI_THINKING",
    "PI_CONTEXT_WINDOW",
    "PI_MAX_TOKENS",
}


class LlmRegistryConfig(StrictModel):
    admin_token: SecretStr = Field(min_length=16)
    master_key: SecretStr

    @model_validator(mode="after")
    def validate_registry(self):
        from agent_dispatcher.llm.secrets import CredentialCipher

        CredentialCipher(self.master_key.get_secret_value())
        return self


class WorkerProfileConfig(StrictModel):
    driver: Literal["pi"]
    runtime_profiles: list[str] = Field(min_length=1)
    approval_supported: bool = False
    # Model API traffic only; target tools and browser keep the runtime's proxies.
    model_proxy_policy: Literal["inherit", "direct"] = "inherit"
    env: dict[str, str] = Field(default_factory=dict)


class ApprovalProfileConfig(StrictModel):
    timeout_seconds: int = Field(default=660, ge=30, le=3600)


class ApprovalClassifierConfig(StrictModel):
    api: Literal["anthropic", "openai-completions", "openai-responses"] = "anthropic"
    disable_thinking: bool = False
    base_url: str = Field(default="", max_length=2048)
    api_key: SecretStr | None = None
    model: str = Field(default="", max_length=256)
    # Reuse a model registered in the LLM registry instead of static
    # credentials: base_url, key, upstream model name and protocol are
    # resolved through the same binding the run path leases.
    registry_model: str | None = Field(default=None, min_length=1, max_length=256)
    timeout_seconds: float = Field(default=20, gt=0, le=120)

    @model_validator(mode="after")
    def validate_credentials(self):
        if self.registry_model:
            if self.base_url or self.api_key is not None or self.model:
                raise ValueError(
                    "approval_classifier: use either registry_model or static credentials, not both"
                )
        elif not self.base_url or self.api_key is None or not self.model:
            raise ValueError(
                "approval_classifier: static credentials require base_url, api_key and model"
            )
        return self


class DispatcherConfig(StrictModel):
    database_url: str = "sqlite:///./dispatcher.db"
    deployment_id: str = Field(min_length=1, max_length=128)
    namespace: str = Field(default="default", pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    docker: DockerBackendConfig | None = None
    poll_interval_seconds: float = Field(default=1, gt=0, le=60)
    llm_registry: LlmRegistryConfig | None = None
    clients: dict[str, ClientConfig]
    runtime_profiles: dict[str, RuntimeProfileConfig]
    worker_profiles: dict[str, WorkerProfileConfig]
    approval_profiles: dict[str, ApprovalProfileConfig] = Field(default_factory=dict)
    approval_classifier: ApprovalClassifierConfig | None = None
    runtime_public_url: str | None = Field(default=None, max_length=2048)
    # Shared with the recording gateway only (never a Worker); authorizes
    # POST /v1/gateway/identity credential lookups. Runs with published
    # identities are admitted only when it is set (gateway injection is the
    # one way a Step's requests carry an identity).
    gateway_identity_token: SecretStr | None = Field(default=None, min_length=32)

    @model_validator(mode="after")
    def validate_topology(self) -> DispatcherConfig:
        self._validate_llm()
        if self.llm_registry and any(
            self.llm_registry.admin_token == client.token
            for client in self.clients.values()
        ):
            raise ValueError("admin and client tokens must be independent")
        client_tokens = [
            client.token.get_secret_value() for client in self.clients.values()
        ]
        if len(client_tokens) != len(set(client_tokens)):
            raise ValueError("Dispatcher client service tokens must be unique")
        if not self.runtime_profiles:
            raise ValueError("at least one runtime profile is required")
        if self.docker is None:
            raise ValueError("Docker profiles require docker backend configuration")
        unknown_runtime_profiles = {
            profile_name
            for worker in self.worker_profiles.values()
            for profile_name in worker.runtime_profiles
            if profile_name not in self.runtime_profiles
        }
        if unknown_runtime_profiles:
            raise ValueError(
                "worker profiles reference unknown runtime profiles: "
                + ", ".join(sorted(unknown_runtime_profiles))
            )
        if self.approval_profiles and not self.runtime_public_url:
            raise ValueError("approval profiles require runtime_public_url")
        return self

    def _validate_llm(self) -> None:
        for client in self.clients.values():
            for permission, profiles in (
                (client.worker_profiles, self.worker_profiles),
                (client.runtime_profiles, self.runtime_profiles),
            ):
                if permission is not None and not set(permission) <= profiles.keys():
                    raise ValueError("client references unknown execution profile")
        profiles = list(self.worker_profiles.values())
        profiles += [
            self.runtime_profiles[n]
            for w in self.worker_profiles.values()
            for n in w.runtime_profiles
            if n in self.runtime_profiles
        ]
        if any("PI_MODEL_PROXY_POLICY" in p.env for p in profiles):
            raise ValueError(
                "configure model_proxy_policy on the worker, not PI_MODEL_PROXY_POLICY"
            )
        if any(LLM_ENV & p.env.keys() for p in profiles):
            raise ValueError(
                "Pi model environment is managed only by the database registry"
            )

    @classmethod
    def load(cls, path: str | Path) -> DispatcherConfig:
        config_path = Path(path)
        unresolved: set[str] = set()

        def expand(match: re.Match[str]) -> str:
            name = match.group("braced") or match.group("bare")
            default = match.group("default")
            value = os.environ.get(name)
            if default is not None:
                return value or default
            if value is None:
                unresolved.add(name)
                return match.group(0)
            return value

        # Shell-style ${NAME:-default}: use the default for unset or empty values.
        # Expand once so dollar signs in injected credentials remain literal.
        raw = re.sub(
            r"\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?::-(?P<default>[^}]*))?\}"
            r"|\$(?P<bare>[A-Za-z_][A-Za-z0-9_]*)",
            expand,
            config_path.read_text(encoding="utf-8"),
        )
        if unresolved:
            raise ValueError(
                "missing Dispatcher environment variables: "
                + ", ".join(sorted(unresolved))
            )

        class UniqueLoader(yaml.SafeLoader):
            pass

        def mapping(loader, node):
            explicit_keys = set()
            for key_node, _ in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge":
                    continue
                key = loader.construct_object(key_node)
                if key in explicit_keys:
                    raise ValueError("duplicate YAML mapping key")
                explicit_keys.add(key)
            # Allow YAML merge/anchor overrides; only actual duplicate
            # definitions are rejected. Resolved credential aliases are checked above.
            return yaml.SafeLoader.construct_mapping(loader, node)

        UniqueLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping
        )
        try:
            payload = yaml.load(raw, Loader=UniqueLoader) or {}
        except yaml.YAMLError:
            raise ValueError("invalid Dispatcher YAML") from None
        return cls.model_validate(payload)
