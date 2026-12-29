"""Immutable execution claim passed to a worker."""

from dataclasses import dataclass

from dispatcher_contracts import AgentRunSpecV1


@dataclass(frozen=True, slots=True)
class ClaimedRun:
    run_id: str
    client_id: str
    spec: AgentRunSpecV1
    attempt: int
    token: str
    approval_token: str | None = None
    llm_key_id: str | None = None
    llm_route: dict | None = None
    tool_token: str | None = None
