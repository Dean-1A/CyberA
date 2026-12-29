from __future__ import annotations

import threading

from agent_dispatcher.runtimes.base import RuntimeProcess


class RunCancellation:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._process: RuntimeProcess | None = None
        self._reason: str | None = None

    def attach(self, process: RuntimeProcess | None) -> None:
        with self._lock:
            self._process = process
            reason = self._reason
        if process is not None and reason is not None:
            process.cancel(reason)

    def cancel(self, reason: str) -> bool:
        with self._lock:
            changed = self._reason is None
            self._reason = self._reason or reason
            process = self._process
        if process is not None:
            process.cancel(self._reason)
        return changed

    @property
    def reason(self) -> str | None:
        with self._lock:
            return self._reason
