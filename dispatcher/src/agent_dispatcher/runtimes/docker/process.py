from __future__ import annotations

import logging
import threading
import time
from contextlib import suppress
from typing import Any

from agent_dispatcher.runtimes.base import ProcessResult

LOG = logging.getLogger(__name__)


class DockerProcess:
    def __init__(
        self,
        container,
        command: list[str],
        env: dict[str, str],
        cwd: str,
        *,
        timeout_seconds: int | None,
        idle_timeout_seconds: int | None,
    ) -> None:
        self.container = container
        self.api = container.client.api
        self.command = command
        self.env = env
        self.cwd = cwd
        self.timeout_seconds = timeout_seconds
        self.idle_timeout_seconds = idle_timeout_seconds
        self.exec_id: str | None = None
        self.reader: threading.Thread | None = None
        self.done = threading.Event()
        self.stdout: list[str] = []
        self.stderr: list[str] = []
        self._output_lock = threading.Lock()
        self.returncode: int | None = None
        self.cancel_reason: str | None = None
        self.timed_out = False
        self.started_at = 0.0
        self.last_output_at = 0.0

    def start(self) -> None:
        value = self.api.exec_create(
            self.container.id,
            self.command,
            stdout=True,
            stderr=True,
            stdin=False,
            tty=False,
            environment=self.env,
            workdir=self.cwd,
        )
        self.exec_id = str(value["Id"])
        self.started_at = self.last_output_at = time.monotonic()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def wait(self, timeout: float | None) -> bool:
        finished = self.done.wait(timeout)
        if finished:
            return True
        now = time.monotonic()
        if self.timeout_seconds and now - self.started_at >= self.timeout_seconds:
            self.timed_out = True
            self.cancel("process timeout")
        elif self.idle_timeout_seconds and now - self.last_output_at >= self.idle_timeout_seconds:
            self.timed_out = True
            self.cancel("process idle timeout")
        return self.done.is_set()

    def drain_output(self) -> tuple[str, str]:
        with self._output_lock:
            stdout = "".join(self.stdout)
            stderr = "".join(self.stderr)
            self.stdout.clear()
            self.stderr.clear()
        return stdout, stderr

    def finish(self, timeout: float | None = None) -> ProcessResult:
        if self.reader is not None:
            self.reader.join(timeout)
            if self.reader.is_alive():
                self.cancel("process finish timeout")
                self.reader.join(5)
        stdout, stderr = self.drain_output()
        return ProcessResult(
            returncode=self.returncode if self.returncode is not None else 1,
            stdout=stdout,
            stderr=stderr,
            timed_out=self.timed_out,
            cancelled=self.cancel_reason is not None,
            cancel_reason=self.cancel_reason,
        )

    def cancel(self, reason: str) -> None:
        self.cancel_reason = self.cancel_reason or reason
        if self.exec_id is None:
            return
        try:
            details = self.api.exec_inspect(self.exec_id)
        except Exception as exc:  # noqa: BLE001 - Docker SDK exception types vary
            LOG.warning("failed to inspect Docker exec %s: %s", self.exec_id, exc)
            return
        if not details.get("Running"):
            return
        pid = details.get("Pid")
        if not pid:
            LOG.warning("Docker exec %s has no PID", self.exec_id)
            return
        for command in (["kill", "-KILL", str(pid)], ["sh", "-lc", f"kill -KILL {pid}"]):
            try:
                result = self.container.exec_run(command, stdout=False, stderr=False)
                if getattr(result, "exit_code", 1) in {0, 1}:
                    return
            except Exception:  # noqa: BLE001 - try the portable fallback
                continue

    def _read(self) -> None:
        assert self.exec_id is not None
        stream: Any | None = None
        try:
            stream = self.api.exec_start(
                self.exec_id,
                detach=False,
                tty=False,
                stream=True,
                demux=True,
            )
            for chunk in stream:
                stdout, stderr = chunk if isinstance(chunk, tuple) else (chunk, None)
                self._ingest(stdout, self.stdout)
                self._ingest(stderr, self.stderr)
        except Exception as exc:  # noqa: BLE001 - retain SDK error as stderr
            with self._output_lock:
                self.stderr.append(str(exc))
        finally:
            close = getattr(stream, "close", None)
            if callable(close):
                with suppress(Exception):
                    close()
            self.returncode = self._exit_code()
            self.done.set()

    def _exit_code(self) -> int:
        if self.exec_id is None:
            return 1
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                value = self.api.exec_inspect(self.exec_id).get("ExitCode")
            except Exception:  # noqa: BLE001
                return 137 if self.cancel_reason else 1
            if value is not None:
                return int(value)
            time.sleep(0.1)
        return 137 if self.cancel_reason else 1

    def _ingest(self, chunk, target: list[str]) -> None:
        if not chunk:
            return
        text = chunk.decode(errors="replace") if isinstance(chunk, bytes) else str(chunk)
        with self._output_lock:
            target.append(text)
        self.last_output_at = time.monotonic()
