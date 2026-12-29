from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from dispatcher_contracts import (
    RuntimeSpec,
)


@dataclass(frozen=True, slots=True)
class EnvironmentHandle:
    id: str
    external_id: str
    state: str
    links: dict[str, str]


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    cancel_reason: str | None = None


class WorkerProcessError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class RuntimeProcess(Protocol):
    def start(self) -> None: ...

    def wait(self, timeout: float | None) -> bool: ...

    def drain_output(self) -> tuple[str, str]: ...

    def finish(self, timeout: float | None = None) -> ProcessResult: ...

    def cancel(self, reason: str) -> None: ...


class ExecutionRuntime(Protocol):
    def close(self) -> None: ...

    def ensure(self, client_id: str, spec: RuntimeSpec, *, preserve_existing: bool = False) -> EnvironmentHandle: ...

    def write_text(
        self, environment: EnvironmentHandle, path: str, content: str
    ) -> None: ...

    def read_text(self, environment: EnvironmentHandle, path: str) -> str | None: ...

    def start_process(
        self,
        environment: EnvironmentHandle,
        *,
        command: list[str],
        env: dict[str, str],
        cwd: str,
        timeout_seconds: int | None,
        idle_timeout_seconds: int | None,
    ) -> RuntimeProcess: ...

    def browser_request(self, environment: EnvironmentHandle, command: dict) -> dict: ...

    def stop(self, environment: EnvironmentHandle) -> None: ...

    def destroy(self, environment: EnvironmentHandle) -> None: ...
