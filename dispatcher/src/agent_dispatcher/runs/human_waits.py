"""Bounded, callback-authorized login waits; never a worker-supplied time grant.

The browser requests are process-local too. After a restart a fresh authorized
status callback can recreate tracking, but no stale capability extends a lease.
"""

from __future__ import annotations

import math
import re
import threading
import time
from dataclasses import dataclass

REQUEST_ID = re.compile(r"(?:lreq|oreq)-[a-f0-9]{12}\Z")
MAX_WAIT_SECONDS = 1800
# Keep completed wait accounting beyond the maximum bounded execution budget
# (24h) plus a human wait. A one-hour cache can prematurely kill a long Run.
RETENTION_SECONDS = 90_000
MAX_WAITS = 4096
PENDING = {"pending", "submitting"}
TERMINAL = {
    "handed_back",
    "submitted",
    "answered",
    "cancelled",
    "expired",
    "discarded",
}


@dataclass
class HumanWait:
    started_at: float
    expires_at: float
    finished_at: float | None = None


class HumanLoginWaits:
    def __init__(self, *, clock=time.time):
        self.clock = clock
        self._lock = threading.Lock()
        self._waits: dict[tuple[str, int, str], HumanWait] = {}

    def _clean(self, now):
        for key, wait in list(self._waits.items()):
            end = min(
                wait.finished_at if wait.finished_at is not None else now, wait.expires_at
            )
            if end + RETENTION_SECONDS < now:
                self._waits.pop(key, None)

    def observe(self, run_id: str, attempt: int, value: dict):
        """Accept only a bounded status fetched from the configured callback."""
        request_id = value.get("request_id")
        expires_at = value.get("expires_at")
        status = value.get("status")
        if (
            not isinstance(request_id, str)
            or not REQUEST_ID.fullmatch(request_id)
            or value.get("run_id") != run_id
            or type(value.get("attempt")) is not int
            or value["attempt"] != attempt
            or status not in PENDING | TERMINAL
            or type(expires_at) not in (int, float)
            or not math.isfinite(expires_at)
            or value.get("pending") is not (status in PENDING)
        ):
            raise ValueError("Invalid human login wait identity or state")
        now = self.clock()
        if expires_at > now + MAX_WAIT_SECONDS + 5:
            raise ValueError("Human login wait exceeds its maximum lifetime")
        key = (run_id, attempt, request_id)
        with self._lock:
            self._clean(now)
            wait = self._waits.get(key)
            if wait is None:
                if len(self._waits) >= MAX_WAITS:
                    raise ValueError("Human login wait registry is full")
                wait = HumanWait(started_at=now, expires_at=expires_at)
                self._waits[key] = wait
            elif wait.expires_at != expires_at:
                raise ValueError("Human login wait identity changed its deadline")
            if wait.finished_at is not None and status in PENDING:
                raise ValueError("A completed human login wait cannot restart")
            if status not in PENDING and wait.finished_at is None:
                wait.finished_at = now

    def finished(self, run_id: str, attempt: int, request_id: str):
        with self._lock:
            wait = self._waits.get((run_id, attempt, request_id))
            return wait is not None and wait.finished_at is not None

    def finish(self, run_id: str, attempt: int, request_id: str):
        """Terminate a tracked wait when the callback proves it is gone (404/409).

        The polling client raises on these terminal statuses without a status
        payload to observe(); leaving the marker unfinished would keep blocking
        every other live tool until the original deadline.
        """
        with self._lock:
            wait = self._waits.get((run_id, attempt, request_id))
            if wait is not None and wait.finished_at is None:
                wait.finished_at = self.clock()

    def intervals(self, run_id: str, attempt: int):
        now = self.clock()
        with self._lock:
            self._clean(now)
            return [
                (wait.started_at, min(wait.finished_at if wait.finished_at is not None else now, wait.expires_at))
                for (owner, generation, _), wait in self._waits.items()
                if (owner, generation) == (run_id, attempt)
            ]

    def active(self, run_id: str, attempt: int):
        now = self.clock()
        with self._lock:
            self._clean(now)
            return [
                request_id
                for (owner, generation, request_id), wait in self._waits.items()
                if (owner, generation) == (run_id, attempt)
                and wait.finished_at is None
                and now < wait.expires_at
            ]


def covered_seconds(intervals):
    """Union overlapping approval/login intervals instead of double-freezing time."""
    end = None
    seconds = 0.0
    for start, stop in sorted(intervals):
        start = max(start, end) if end is not None else start
        if stop > start:
            seconds += stop - start
        end = max(end, stop) if end is not None else stop
    return seconds
