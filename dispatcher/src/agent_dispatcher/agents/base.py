from __future__ import annotations

import abc
import json
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable

from dispatcher_contracts import AgentRunSpecV1, RunEvent

from agent_dispatcher.config import WorkerProfileConfig
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runs.timeline import RawEvent, build_events


@dataclass(frozen=True, slots=True)
class PreparedWorker:
    command: list[str]
    env: dict[str, str]
    files: dict[str, str] = field(default_factory=dict)
    session_id: str | None = None


def json_lines(text: str) -> list[dict]:
    values = []
    for line in text.splitlines():
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            values.append(value)
    return values


def shell_with_prompt(
    argv: list[str],
    prompt_path: str,
    *,
    stdin: bool = False,
    separator: bool = True,
    shell_args: str = "",
) -> list[str]:
    # shell_args is appended unquoted, for arguments expanded from the env.
    command = shlex.join(argv) + (f" {shell_args}" if shell_args else "")
    if stdin:
        return ["sh", "-lc", f"{command} < {shlex.quote(prompt_path)}"]
    boundary = " -- " if separator else " "
    return [
        "sh",
        "-lc",
        f'{command}{boundary}"$(cat {shlex.quote(prompt_path)})"',
    ]


class AgentOutputParser:
    def __init__(
        self,
        driver: AgentDriver,
        prepared_session: str | None,
        *,
        redact_data: Callable[[Any], Any] | None = None,
    ) -> None:
        self.driver = driver
        self.redact_data = redact_data
        self.session_id = prepared_session
        self.state = driver.new_event_state()
        self._remainder = ""
        self._stderr: list[str] = []
        self._pending: list[RunEvent] = []
        self._finished = False

    def feed(self, stdout: str, stderr: str) -> list[RunEvent]:
        if self._finished:
            raise RuntimeError("agent output parser is already finished")
        if stderr:
            self._stderr.append(stderr)
        if stdout:
            text = self._remainder + stdout
            lines = text.split("\n")
            self._remainder = lines.pop()
            self._parse_lines(lines)
        return list(self._pending)

    def finish(self) -> list[RunEvent]:
        if not self._finished:
            if self._remainder.strip():
                self._parse_lines([self._remainder])
            self._remainder = ""
            error = "".join(self._stderr)
            if error:
                self._pending.extend(build_events([], error))
            self._stderr.clear()
            self._finished = True
        return list(self._pending)

    def acknowledge(self, count: int) -> None:
        if count < 0 or count > len(self._pending):
            raise ValueError("invalid agent event acknowledgement")
        del self._pending[:count]

    def _parse_lines(self, lines: list[str]) -> None:
        raw: list[RawEvent] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if not isinstance(value, dict):
                continue
            session = self.driver.extract_session(self.session_id, line, "")
            if session is not None:
                self.session_id = session
            if self.redact_data is not None:
                # Protect structured tool arguments/results before JSON and truncation.
                value = self.redact_data(value)
            raw.extend(self.driver.parse_event(value, self.state))
        if raw:
            self._pending.extend(build_events(raw, ""))


class AgentDriver(abc.ABC):
    type_name: str

    def event_parser(
        self,
        prepared_session: str | None,
        *,
        redact_data: Callable[[Any], Any] | None = None,
    ) -> AgentOutputParser:
        return AgentOutputParser(self, prepared_session, redact_data=redact_data)

    def new_event_state(self) -> Any:
        return None

    def parse_event(self, event: dict, state: Any) -> list[RawEvent]:
        del event, state
        return []

    def model_name(self, profile: WorkerProfileConfig) -> str | None:
        """Upstream model of a leased attempt profile (see LlmPool.profile)."""
        return profile.env.get("PI_MODEL")

    @abc.abstractmethod
    def healthcheck(self, profile: WorkerProfileConfig) -> list[str]: ...

    @abc.abstractmethod
    def prepare_execute(
        self,
        profile: WorkerProfileConfig,
        paths: RunPaths,
        *,
        run_id: str,
        session_id: str | None,
    ) -> PreparedWorker: ...

    @abc.abstractmethod
    def extract_session(
        self, prepared: str | None, stdout: str, stderr: str
    ) -> str | None: ...

    def agents_md_path(self, prepared: PreparedWorker) -> str | None:
        """Where this driver reads Run-level AGENTS.md; None when unsupported."""
        del prepared
        return None

    def runtime_files(
        self,
        paths: RunPaths,
        *,
        run_id: str,
    ) -> dict[str, str]:
        del paths, run_id
        return {}

    def run_env(self, spec: AgentRunSpecV1, env: dict[str, str]) -> dict[str, str]:
        """Driver variables derived from the Run and its final environment."""
        del spec, env
        return {}
