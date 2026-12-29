"""Project admission and bounded capacity hints; Dispatcher owns Key reservations."""

import logging
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

from dispatcher_contracts import LlmCapacity
from sqlalchemy import func, select

from cyber_agent.core.model_settings import ScenarioAdmission, load_settings
from cyber_agent.core.projects.models import (
    SLOT_PROJECT_STATUSES,
    Project,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.persistence.database import row_model
from cyber_agent.persistence.scope import namespace, project_scope
from cyber_agent.persistence.tables import project_runs, projects

MAX_SNAPSHOT_SECONDS = 15
CAPABILITIES_SECONDS = 60
LOG = logging.getLogger(__name__)


class CapacityDeferred(Exception):
    pass


def route_key(spec):
    return (
        spec.worker_profile,
        spec.runtime.kind,
        spec.runtime.profile,
        spec.llm_model_id,
    )


def profile_key(profile):
    return (
        profile.worker_profile,
        profile.runtime_kind,
        profile.runtime_profile,
        profile.llm_model_id,
    )


class CapacityAdmission:
    def __init__(self):
        self.snapshot = None
        self._deadline = 0.0
        self._latest_at = None
        self._spent = 0
        self._profile_spent = Counter()
        # Runtime profiles the Dispatcher reports as running the project browser
        # service; None until a Dispatcher that reports them answers. The last
        # answer is kept.
        self.browser_service_profiles = None
        self._capabilities_at = None

    def refresh_capabilities(self, client):
        now = time.monotonic()
        if self._capabilities_at is not None and now - self._capabilities_at < CAPABILITIES_SECONDS:
            return
        try:
            profiles = client.capabilities().browser_service_runtime_profiles
            profiles = frozenset(profiles) if profiles is not None else None
        except Exception:
            LOG.warning("Dispatcher capabilities unavailable; keeping last browser service profiles")
            return
        self._capabilities_at = now
        self.browser_service_profiles = profiles

    def refresh(self, client):
        self.refresh_capabilities(client)
        try:
            snapshot = client.get_llm_capacity()
        except Exception:
            LOG.warning(
                "Dispatcher capacity unavailable; bounded cached admission only"
            )
            return
        if not isinstance(snapshot, LlmCapacity):
            self.snapshot = None
            return
        now = datetime.now(UTC)
        start, end = snapshot.snapshot_at, snapshot.valid_until
        if (
            start.utcoffset() is None
            or end.utcoffset() is None
            or start > now
            or end <= start
        ):
            self.snapshot = None
            return
        end = min(end, start + timedelta(seconds=MAX_SNAPSHOT_SECONDS))
        if (
            not snapshot.ready
            or end <= now
            or len({profile_key(p) for p in snapshot.profiles})
            != len(snapshot.profiles)
        ):
            self.snapshot = None
            return
        if self._latest_at is not None and start <= self._latest_at:
            return
        self.snapshot = snapshot
        self._latest_at = start
        self._deadline = time.monotonic() + (end - now).total_seconds()
        self._spent = 0
        self._profile_spent.clear()

    def current(self):
        snapshot = self.snapshot
        # The monotonic deadline already encodes min(valid_until, clamp) from
        # refresh(); a second wall-clock comparison would add nothing.
        if snapshot is None or time.monotonic() >= self._deadline:
            return None
        return snapshot

    def total(self):
        snapshot = self.current()
        return snapshot.effective_capacity if snapshot else 0

    def available(self):
        snapshot = self.current()
        return (
            max(
                0,
                min(snapshot.effective_capacity, snapshot.effective_available)
                - self._spent,
            )
            if snapshot
            else 0
        )

    def require(self, specs):
        snapshot = self.current()
        if not snapshot or len(specs) > self.available():
            raise CapacityDeferred
        profiles = {profile_key(p): p for p in snapshot.profiles}
        counts = Counter(route_key(spec) for spec in specs)
        for key, count in counts.items():
            profile = profiles.get(key)
            if profile is None or count + self._profile_spent[key] > min(
                profile.effective_capacity, profile.effective_available
            ):
                raise CapacityDeferred

    def allows(self, spec, selected=()):
        try:
            self.require([*selected, spec])
        except CapacityDeferred:
            return False
        return True

    def __call__(self, spec, selected=()):
        return self.allows(spec, selected)

    def resume_candidates(self, parent, models):
        """Eligible, not necessarily idle: full slots retain normal queue semantics."""
        snapshot = self.current()
        budget = parent.context.get("model_input_context_budget")
        if snapshot is None:
            return None  # A stale capacity hint cannot drive a terminal decision.
        if budget is None:
            return []  # No verified compatible resume target for legacy metadata.
        profiles = {profile_key(p): p for p in snapshot.profiles}
        eligible = []
        for model in models:
            key = (*route_key(parent.spec)[:3], model)
            profile = profiles.get(key)
            if (
                profile
                and profile.key_capacity > 0
                and profile.input_context_budget is not None
                and profile.input_context_budget >= budget
            ):
                eligible.append(model)
        return eligible

    def committed(self, specs):
        self._spent += len(specs)
        self._profile_spent.update(route_key(spec) for spec in specs)


def occupancy(conn):
    """Pending Run counts per project, and every project of this namespace."""
    pending = dict(
        conn.execute(
            select(project_runs.c.project_id, func.count())
            .where(
                project_scope(conn, project_runs.c.project_id),
                project_runs.c.status.in_(sorted(PENDING_STATUSES)),
            )
            .group_by(project_runs.c.project_id)
        ).all()
    )
    owners = [
        row_model(Project, row)
        for row in conn.execute(
            select(projects).where(projects.c.namespace == namespace(conn))
        ).mappings()
    ]
    return pending, owners


def running_projects(pending, owners) -> dict[str, ProjectType]:
    """Projects holding a running-project slot, as ``{id: project_type}``.

    An admitted project keeps its slot between Agent stages, and pending
    cleanup keeps it until its Runs stop. Held continuations need no extra
    term: only ACTIVE projects hold them, and ACTIVE is a slot status.
    """
    return {
        owner.id: owner.project_type
        for owner in owners
        if owner.status in SLOT_PROJECT_STATUSES or pending.get(owner.id)
    }


def project_slot_available(settings, running, project_id, project_type) -> bool:
    """Whether the project holds, or may take, a slot under global and scenario limits."""
    if project_id in running:
        return True
    scoped = settings.scenarios.get(project_type) or ScenarioAdmission()
    return len(running) < settings.max_running_projects and (
        sum(kind == project_type for kind in running.values())
        < scoped.max_running_projects
    )


def project_capacity(conn, project, scenarios, admission):
    """Combine business limits with Dispatcher availability, including held slots.

    Read-only: the coordinator still owns admission locking and Run reservations.
    """
    pending, owners = occupancy(conn)
    occupied = dict(pending)
    for owner in owners:
        # Only an ACTIVE scenario project can hold slots; held_run_ids would
        # return an empty set for anything else after its own queries.
        if (
            owner.project_type in scenarios.project_types
            and owner.status is ProjectStatus.ACTIVE
        ):
            held = scenarios.get(owner.project_type).held_run_ids(conn, owner)
            occupied[owner.id] = occupied.get(owner.id, 0) + len(held)
    own = occupied.get(project.id, 0)
    settings = load_settings(conn).admission
    active_limit = settings.max_active_runs
    total = admission.total()
    active_limit = total if active_limit == "auto" else min(active_limit, total)
    # Admission and the scheduler must agree: the scenario owns the per-project limit.
    scoped = settings.for_scenario(project.project_type.value)
    scoped_occupied = [
        occupied.get(owner.id, 0)
        for owner in owners
        if owner.project_type == project.project_type
    ]
    scoped_limit = total if scoped.max_active_runs == "auto" else scoped.max_active_runs
    if not project_slot_available(
        settings, running_projects(pending, owners), project.id, project.project_type
    ):
        return 0
    limits = [
        active_limit - sum(occupied.values()),
        scoped_limit - sum(scoped_occupied),
        scoped.project_run_limit - own,
        admission.available(),
    ]
    return max(0, min(limits))
