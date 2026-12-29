from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RunPaths:
    root: str
    home: str
    work: str
    prompt: str
    tools: str
    result: str
    mcp: str

    @classmethod
    def for_attempt(cls, run_id: str, attempt: int) -> RunPaths:
        root = f"/tmp/agent-dispatcher/runs/{run_id}/attempt-{attempt}"
        return cls(
            root=root,
            home=f"{root}/home",
            work=f"{root}/work",
            prompt=f"{root}/prompt.md",
            tools=f"{root}/result-tools.json",
            result=f"{root}/result.json",
            mcp=f"{root}/mcp.json",
        )
