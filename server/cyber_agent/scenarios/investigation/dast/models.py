"""DAST scenario request/result contracts."""

from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator

from cyber_agent.scenarios.investigation.assets.identity import host_name
from cyber_agent.scenarios.investigation.origin import InvalidOrigin, normalize_origin
from cyber_agent.scenarios.investigation.settings import ProjectSettings


class CreateDastProject(ProjectSettings):
    """Project settings (decide_quiet_mode, ...) may be chosen at creation."""

    project_type: Literal["dast"]
    title: str | None = Field(default=None, max_length=300)
    entry_url: str = Field(min_length=1, max_length=2048)
    scope_note: str | None = Field(default=None, max_length=4000)
    # Optional starting instruction for the agent, seeded as a project Hint.
    hint: str | None = Field(default=None, max_length=10_000)
    # Accounts the project may log in with, chosen at creation: the workbench
    # asks and API callers may omit it for an anonymous project.
    account_mode: Literal["none", "single", "dual"] = "none"
    workspace_url: str | None = Field(
        default=None, max_length=2048, pattern=r"^https?://"
    )
    preferred_worker: str | None = Field(
        default=None, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/~-]*$"
    )
    # Optional runtime profile override for this project's worker environment;
    # unset keeps the deployment default (CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE).
    runtime_profile: str | None = Field(
        default=None, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/~-]*$"
    )

    @field_validator("entry_url")
    @classmethod
    def authorized_http_entry(cls, value: str) -> str:
        try:
            normalize_origin(value)
        except InvalidOrigin as exc:
            raise ValueError(f"entry_url is invalid: {exc}") from exc
        if any(ord(c) < 32 or c.isspace() or c == "\\" for c in value):
            raise ValueError("entry_url must be an HTTP(S) URL without credentials")
        host_name(urlsplit(value).hostname)  # rejects malformed hosts and bare IP fragments
        return value
