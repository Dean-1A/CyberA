"""Pause a gateway (Key) whose transport keeps failing across independent Runs.

A Key is paused until a synthetic probe succeeds, so recovery is tested without
sacrificing a Step's attempt. Only faults that say the *gateway* is the problem
count (``transient_error``: 5xx, 429, connection loss, intermediary block pages).
A request the upstream rejects (400) or a Key it rejects (JSON 401/403) says
nothing about the other Runs using the same gateway.

State lives in this process. A restart forgets the pauses, but failures are counted
from the persisted attempts, so a gateway that is still down is paused again by its
next failure. Running several Dispatcher processes against one database would need
this state shared (a table), because each process would pause and probe on its own.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta

from dispatcher_contracts.model_faults import ModelFault
from sqlalchemy import select

from agent_dispatcher.persistence import utcnow
from agent_dispatcher.persistence.tables import agent_run_attempts
from agent_dispatcher.persistence.tables import llm_key_leases as leases

LOG = logging.getLogger(__name__)

TRANSIENT_CODE = "model_transient_error"
UNAVAILABLE_CODE = "model_gateway_unavailable"

WINDOW = timedelta(minutes=5)
MIN_FAILURES = 3
MIN_RUNS = 2  # One session failing alone is that session's problem, not the gateway's.
BASE_PAUSE = timedelta(minutes=2)
MAX_PAUSE = timedelta(minutes=30)
TRIP_MEMORY = timedelta(hours=1)  # Stable this long after recovery: back off from scratch.
PROBE_STALE = timedelta(minutes=2)  # A probe claim older than this is abandoned.


def pause_for(trips: int) -> timedelta:
    return min(BASE_PAUSE * 2 ** max(trips - 1, 0), MAX_PAUSE)


@dataclass
class Breaker:
    trips: int
    opened_at: datetime
    paused_until: datetime
    fault: ModelFault
    probe_started_at: datetime | None = None
    recovered_at: datetime | None = None

    @property
    def paused(self) -> bool:
        return self.recovered_at is None


class GatewayBreakers:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: dict[str, Breaker] = {}

    def paused(self) -> set[str]:
        with self._lock:
            return {key_id for key_id, b in self._state.items() if b.paused}

    def observe_failure(self, conn, claimed, fault: ModelFault, now=None) -> bool:
        """Count one gateway-class failure of ``claimed``'s Key; True while it is paused.

        Called before the attempt is marked failed, so the current failure is added
        to the prior ones here.
        """
        key_id = claimed.llm_key_id
        if not key_id:
            return False
        now = now or utcnow()
        with self._lock:
            breaker = self._state.get(key_id)
            if breaker is not None and breaker.paused:
                return True
            floor = now - WINDOW
            if breaker is not None:
                floor = max(floor, breaker.recovered_at)  # Failures before recovery are settled.
            prior_runs = list(
                conn.execute(
                    select(agent_run_attempts.c.run_id)
                    .select_from(
                        agent_run_attempts.join(
                            leases,
                            (leases.c.run_id == agent_run_attempts.c.run_id)
                            & (leases.c.attempt == agent_run_attempts.c.attempt),
                        )
                    )
                    .where(
                        leases.c.key_id == key_id,
                        agent_run_attempts.c.status == "failed",
                        agent_run_attempts.c.error_code == TRANSIENT_CODE,
                        agent_run_attempts.c.finished_at >= floor,
                    )
                ).scalars()
            )
            runs = {*prior_runs, claimed.run_id}
            if len(prior_runs) + 1 < MIN_FAILURES or len(runs) < MIN_RUNS:
                return False
            trips = 1
            if breaker is not None and now - breaker.recovered_at < TRIP_MEMORY:
                trips = breaker.trips + 1
            self._state[key_id] = Breaker(
                trips=trips, opened_at=now, paused_until=now + pause_for(trips), fault=fault
            )
            LOG.warning(
                "gateway paused key=%s trips=%d until=%s",
                key_id,
                trips,
                (now + pause_for(trips)).isoformat(),
            )
            return True

    def claim_due_probes(self, now=None) -> list[str]:
        """Take the paused Keys whose pause ended and that nobody is probing."""
        now = now or utcnow()
        claimed = []
        with self._lock:
            for key_id, b in self._state.items():
                if not b.paused or b.paused_until > now:
                    continue
                if b.probe_started_at is not None and b.probe_started_at >= now - PROBE_STALE:
                    continue
                b.probe_started_at = now
                claimed.append(key_id)
        return claimed

    def probe_succeeded(self, key_id, now=None) -> bool:
        now = now or utcnow()
        with self._lock:
            b = self._state.get(key_id)
            if b is None or not b.paused:
                return False
            b.recovered_at, b.probe_started_at = now, None
            return True

    def release_probe(self, key_id) -> None:
        """The probe could not run (no free slot on the Key): try again next pass."""
        with self._lock:
            if (b := self._state.get(key_id)) is not None:
                b.probe_started_at = None

    def probe_failed(self, key_id, fault: ModelFault, now=None) -> None:
        now = now or utcnow()
        with self._lock:
            b = self._state.get(key_id)
            if b is None or not b.paused:
                return
            b.trips += 1
            b.paused_until = now + pause_for(b.trips)
            b.probe_started_at, b.fault = None, fault

    def clear(self, key_id, now=None) -> bool:
        """Administrator override: same as a successful probe."""
        return self.probe_succeeded(key_id, now)

    def views(self) -> list[dict]:
        with self._lock:
            return [
                {
                    "key_id": key_id,
                    "paused": b.paused,
                    "trips": b.trips,
                    "opened_at": b.opened_at,
                    "paused_until": b.paused_until,
                    "recovered_at": b.recovered_at,
                    "fault": b.fault.model_dump(),
                }
                for key_id, b in sorted(self._state.items())
            ]
