"""Flat Dispatcher coordination; scenario adapters alone decide stage barriers."""

from __future__ import annotations

import logging
import threading
from datetime import timedelta

import httpx
from sqlalchemy import case, func, select

from cyber_agent.core.model_settings import load_settings
from cyber_agent.core.projects.locks import ProjectLocks
from cyber_agent.core.projects.models import (
    ProjectNotFound,
    ProjectStatus,
)
from cyber_agent.core.projects.repository import (
    delete_project,
    get_project,
    set_status,
)
from cyber_agent.core.runs.callbacks import ResultService
from cyber_agent.core.runs.capacity import (
    CapacityAdmission,
    CapacityDeferred,
    occupancy,
    project_capacity,
    project_slot_available,
    running_projects,
)
from cyber_agent.core.runs.client import DispatcherClient, DispatcherServerConfig
from cyber_agent.core.runs.model_faults import retain_quota_work
from cyber_agent.core.runs.models import PENDING_STATUSES, TERMINAL_STATUSES, ProjectRun
from cyber_agent.core.runs.repository import (
    RunConflict,
    freeze_run,
    get_run,
    list_runs,
    lock_run,
    observe_run,
    record_error,
)
from cyber_agent.core.scenarios import ScenarioRegistry
from cyber_agent.persistence.database import Database, utc_now
from cyber_agent.persistence.scope import namespace, project_scope
from cyber_agent.persistence.tables import (
    project_runs,
    projects,
)

LOG = logging.getLogger(__name__)

# One tick must return to schedule active projects. Each cleanup step is a
# Dispatcher round-trip, and a terminal project can have dozens of them.
_CLEANUP_ACTIONS_PER_TICK = 4
_USAGE_SYNC_WINDOW = timedelta(hours=6)


def historical_terminal(run):
    return run.status in TERMINAL_STATUSES and isinstance(
        run.context.get("historical_import"), dict
    )


def history_marker():
    return case(
        (
            func.json_type(
                func.json_extract(project_runs.c.context_json, "$.historical_import")
            )
            == "OBJECT",
            1,
        ),
        else_=None,
    )


def environment_unsettled():
    return ~project_runs.c.context_json["environment_settled"].as_boolean().is_(True)


def environment_unknown():
    """SQL: the Run may still gain an environment handle (not history, not settled)."""
    return (
        project_runs.c.environment_id.is_(None)
        & history_marker().is_(None)
        & environment_unsettled()
    )


def usage_sync_pending():
    """One last usage observation for a successful callback, bounded for lost records."""
    return (
        (project_runs.c.status == "succeeded")
        & (project_runs.c.task_kind != "report")
        & (project_runs.c.finished_at >= utc_now() - _USAGE_SYNC_WINDOW)
        & project_runs.c.context_json["usage_sync_pending"].as_boolean().is_(True)
        & history_marker().is_(None)
    )


def environment_final(run):
    """No environment will ever appear for this Run, so nothing is left to sync."""
    return historical_terminal(run) or bool(run.context.get("environment_settled"))


def retains_workspace(project):
    """Reports reuse the workspace after the project completes."""
    return "report_workspace" in project.capabilities


class RunCoordinator:
    def __init__(
        self,
        database: Database,
        scenarios: ScenarioRegistry,
        config: DispatcherServerConfig,
        *,
        client=None,
        locks: ProjectLocks | None = None,
        on_tick=None,
        run_kinds=None,
    ):
        self.database, self.scenarios, self.config = database, scenarios, config
        self.client = client or DispatcherClient(config)
        self._owns_client = client is None
        self.locks = locks or ProjectLocks()
        self.results = ResultService(
            database, scenarios, self.locks, run_kinds=run_kinds
        )
        self._stopped = threading.Event()
        self._tick_lock = threading.Lock()
        self._admission_lock = threading.RLock()
        self._capacity_admission = CapacityAdmission()
        self._thread: threading.Thread | None = None
        self._cursor: str | None = None
        self._on_tick = on_tick
        self._cleaned: dict[str, str] = {}
        self._cleanup_resume: tuple[str, tuple[str, str | None]] | None = None

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._loop, name="run-coordinator", daemon=True
            )
            self._thread.start()

    def close(self):
        self._stopped.set()
        if self._thread is not None:
            self._thread.join()  # Do not dispose the DB/client beneath an in-flight commit.
        if self._owns_client:
            self.client.close()

    def _loop(self):
        while not self._stopped.is_set():
            try:
                self.tick()
            except Exception:
                LOG.error("RunCoordinator tick failed; will retry")
            self._stopped.wait(self.config.interval_seconds)

    def tick(self):
        with self._tick_lock:
            with self.database.connection() as conn:
                kinds = set(
                    conn.execute(
                        select(projects.c.project_type).where(
                            projects.c.namespace == namespace(conn),
                            projects.c.status.in_(
                                ["waiting", "active", "initializing", "verifying"]
                            ),
                        )
                    ).scalars()
                )
            if any(kind in self.scenarios.project_types for kind in kinds):
                with self._admission_lock:
                    self._capacity_admission.refresh(self.client)
            self.results.recover_pending()
            # Include terminal rows without environment handles: callback may beat
            # our first status poll. Otherwise a completed Project could leak an execution environment.
            with self.database.connection() as conn:
                run_ids = list(
                    conn.execute(
                        select(project_runs.c.run_id).where(
                            project_scope(conn, project_runs.c.project_id),
                            project_runs.c.status.in_(
                                sorted(PENDING_STATUSES - {"result_committing"})
                            )
                            | environment_unknown()
                            | usage_sync_pending()
                            | project_runs.c.context_json["browser_release_pending"].as_boolean().is_(True),
                        )
                    ).scalars()
                )
            for run_id in run_ids:
                if self._stopped.is_set():
                    return
                try:
                    self.sync_run(run_id)
                except Exception:
                    LOG.warning("Dispatcher synchronization deferred run=%s", run_id)
            self._admit_waiting_projects()
            with self.database.connection() as conn:
                rows = conn.execute(
                    select(projects.c.id, projects.c.status)
                    .order_by(projects.c.created_at, projects.c.id)
                    .where(projects.c.namespace == namespace(conn))
                ).all()
            for project_id, status in rows:
                if status not in {"active", "initializing"}:
                    continue
                try:
                    with self.locks.for_project(project_id):
                        with self.database.connection() as conn:
                            project = get_project(conn, project_id)
                        self.scenarios.get(project.project_type).advance_project(
                            project
                        )
                except Exception:
                    LOG.warning("trusted scenario task deferred project=%s", project_id)
            with self.database.connection() as conn:
                rows = conn.execute(
                    select(projects.c.id, projects.c.status)
                    .order_by(projects.c.created_at, projects.c.id)
                    .where(projects.c.namespace == namespace(conn))
                ).all()
            active = [project_id for project_id, status in rows if status == "active"]
            if self._cursor in active:
                pivot = active.index(self._cursor) + 1
                ordered = active[pivot:] + active[:pivot]
            else:
                ordered = active
            for project_id in ordered:
                if self._stopped.is_set():
                    return
                try:
                    if self.reconcile_project(project_id, refresh_capacity=False):
                        self._cursor = project_id
                except Exception:
                    LOG.warning("scenario reconcile deferred project=%s", project_id)
            with self.database.connection() as conn:
                history_only = set(
                    conn.execute(
                        select(project_runs.c.project_id)
                        .where(project_scope(conn, project_runs.c.project_id))
                        .group_by(project_runs.c.project_id)
                        .having(
                            func.sum(
                                case(
                                    (
                                        project_runs.c.status.in_(
                                            sorted(TERMINAL_STATUSES)
                                        )
                                        & history_marker().is_not(None),
                                        0,
                                    ),
                                    else_=1,
                                )
                            )
                            == 0
                        )
                    ).scalars()
                )
                reporting = set(
                    conn.execute(
                        select(project_runs.c.project_id)
                        .where(
                            project_scope(conn, project_runs.c.project_id),
                            project_runs.c.task_kind == "report",
                            project_runs.c.status.in_(sorted(PENDING_STATUSES)),
                        )
                        .distinct()
                    ).scalars()
                )
            self._reap_terminal_projects(rows, history_only, reporting)
            if self._on_tick is not None:
                self._on_tick()

    def _reap_terminal_projects(self, rows, history_only, reporting=frozenset()):
        budget = _CLEANUP_ACTIONS_PER_TICK
        resume = self._cleanup_resume
        if resume is not None and resume[0] not in {
            project_id for project_id, _ in rows
        }:
            resume = None
            self._cleanup_resume = None
        # The query is oldest-created first. Reap from the newest end so a
        # just-finished task releases its disk before the historical backlog.
        for project_id, status in reversed(tuple(rows)):
            if self._stopped.is_set():
                return
            terminal = status in {"paused", "failed", "completed", "timed_out"}
            # A pending report keeps the workspace; revisit once it ends.
            if terminal and project_id in reporting:
                self._cleaned.pop(project_id, None)
                continue
            if terminal and project_id in history_only:
                self._cleaned[project_id] = status
                if resume and resume[0] == project_id:
                    resume = None
                    self._cleanup_resume = None
                continue
            if not terminal:
                self._cleaned.pop(project_id, None)
                if resume and resume[0] == project_id:
                    resume = None
                    self._cleanup_resume = None
                continue
            if self._cleaned.get(project_id) == status and not (
                resume and resume[0] == project_id
            ):
                continue
            token = resume[1] if resume and resume[0] == project_id else None
            resume = None
            try:
                leftover, spent = self.cleanup_project(
                    project_id,
                    destroy=status in {"completed", "failed"},
                    preserve_quota=True,
                    action_budget=budget,
                    resume_at=token,
                )
            except Exception:
                LOG.warning("environment cleanup deferred project=%s", project_id)
                self._cleanup_resume = None
                continue
            budget -= spent
            if leftover is not None:
                self._cleanup_resume = (project_id, leftover)
                return
            with self.database.connection() as conn:
                unknown = conn.execute(
                    select(project_runs.c.run_id)
                    .where(project_runs.c.project_id == project_id, environment_unknown())
                    .limit(1)
                ).first()
            if unknown is None:
                self._cleaned[project_id] = status
            self._cleanup_resume = None
            if budget <= 0:
                return

    def capacity(self, conn, project) -> int:
        return project_capacity(
            conn, project, self.scenarios, self._capacity_admission
        )

    def _admit_waiting_projects(self):
        if self._capacity_admission.available() <= 0:
            return
        with self.database.connection() as conn:
            limits = load_settings(conn).admission
            if limits.max_active_runs == 0 or limits.max_running_projects == 0:
                return
            waiting = list(
                conn.execute(
                    select(projects.c.id, projects.c.project_type)
                    .where(
                        projects.c.namespace == namespace(conn),
                        projects.c.status == "waiting",
                    )
                    .order_by(projects.c.queued_at, projects.c.created_at, projects.c.id)
                ).all()
            )
            if not waiting:
                return  # An idle queue costs no per-project work.
            running = running_projects(*occupancy(conn))
            if len(running) >= limits.max_running_projects:
                return
        # A waiting project has no Runs of its own, so its capacity depends only
        # on its type and global state, which only tighten during this pass.
        exhausted = set()
        for project_id, kind in waiting:
            if self._stopped.is_set() or len(running) >= limits.max_running_projects:
                return
            # The same slot gate as project_capacity, without per-project queries.
            if kind in exhausted or not project_slot_available(
                limits, running, project_id, kind
            ):
                continue
            with self._admission_lock, self.locks.for_project(project_id):
                with self.database.transaction() as conn:
                    try:
                        project = get_project(conn, project_id, lock=True)
                    except ProjectNotFound:
                        continue
                    if project.status is not ProjectStatus.WAITING:
                        continue
                    if self.capacity(conn, project) <= 0:
                        exhausted.add(kind)
                        continue
                    scenario = self.scenarios.get(project.project_type)
                    set_status(conn, project_id, scenario.admission_status(conn, project))
                    running[project_id] = kind

    def reconcile_project(self, project_id: str, *, refresh_capacity: bool = True):
        with self._admission_lock:
            if refresh_capacity:
                self._capacity_admission.refresh(self.client)
            try:
                runs, controls = self._freeze_project(project_id)
            except CapacityDeferred:
                return False
            self._capacity_admission.committed([run.spec for run in runs])
        # Reservation and immutable payload are committed before any HTTP.
        for run in runs:
            self.sync_run(run.run_id)
        for run_id, kind, message in controls:
            try:
                self.client.enqueue_control(run_id, kind, message)
            except Exception:
                LOG.warning(
                    "Worker control delivery deferred run=%s kind=%s", run_id, kind
                )
        return bool(runs)

    def _freeze_project(self, project_id: str):
        with self.locks.for_project(project_id):
            with self.database.transaction() as conn:
                project = get_project(conn, project_id, lock=True)
                if project.status is not ProjectStatus.ACTIVE:
                    return [], []
                limits = load_settings(conn).admission
                scoped = limits.scenarios.get(project.project_type.value)
                # A full but valid pool still needs control-only reconciliation
                # so a sole Explore can yield its slot to Reason.
                if (
                    self._capacity_admission.current() is None
                    or limits.max_active_runs == 0
                    or limits.max_running_projects == 0
                    or (
                        scoped
                        and (
                            scoped.max_active_runs == 0
                            or scoped.max_running_projects == 0
                        )
                    )
                ):
                    return [], []
                capacity = self.capacity(conn, project)
                scenario = self.scenarios.get(project.project_type)
                held = scenario.held_run_ids(conn, project)
                drafts = scenario.reconcile(
                    conn,
                    project,
                    capacity + len(held),
                    admit=self._capacity_admission,
                )
                replacements = [
                    d.spec.resume_session_from
                    for d in drafts
                    if d.spec.resume_session_from in held
                ]
                if (
                    len(replacements) != len(set(replacements))
                    or len(drafts) - len(replacements) > capacity
                ):
                    raise RunConflict("scenario exceeded admission capacity")
                for draft in drafts:
                    if draft.spec.resume_session_from in held:
                        parent = get_run(conn, draft.spec.resume_session_from)
                        if (
                            parent.status not in {"succeeded", "yielded"}
                            or parent.project_id != project.id
                            or parent.spec.runtime != draft.spec.runtime
                            or parent.worker_profile != draft.spec.worker_profile
                            or parent.spec.llm_model_id != draft.spec.llm_model_id
                        ):
                            raise RunConflict(
                                "continuation does not replace its held execution slot"
                            )
                if drafts:
                    self._capacity_admission.require([draft.spec for draft in drafts])
                runs = [freeze_run(conn, project, draft) for draft in drafts]
                controls = scenario.drain_control_requests(conn, project)
            return runs, controls

    def sync_run(self, run_id: str, *, environment_action: str | None = None):
        with self.database.connection() as conn:
            original = get_run(conn, run_id)
        kind = self.results.run_kinds.get(original.task_kind)
        if kind is not None:
            kind.sync_run(self, original, environment_action=environment_action)
            return
        if environment_final(original) and not (
            original.status == "succeeded"
            and original.context.get("usage_sync_pending")
            and not historical_terminal(original)
        ):
            return  # Nothing left to cancel, stop or destroy.
        with self.locks.for_project(original.project_id):
            with self.database.transaction() as conn:
                project, local = lock_run(conn, run_id)
                if local.status == "result_committing":
                    return
            try:
                remote = self.client.get_run(run_id)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 404:
                    raise
                if local.status in TERMINAL_STATUSES:
                    return  # Never resurrect an old, already compensated run.
                if environment_action is None:
                    scenario = self.scenarios.get(project.project_type)
                    with self.database.transaction() as conn:
                        current = get_project(conn, project.id, lock=True)
                        if current.status != ProjectStatus.ACTIVE or scenario.expire_project(conn, current):
                            environment_action = "stop"
                if environment_action is not None:
                    # Reserve a terminal remote record using the frozen identity.
                    # Never make a missing Run executable just to cancel it.
                    remote = self.client.cancel_run(
                        run_id,
                        "Project cleanup before remote creation",
                        environment_action=(
                            "retain"
                            if getattr(getattr(local.spec, "execution", None), "browser_access", None) is not None
                            else environment_action
                        ),
                        spec=local.spec,
                    )
                else:
                    try:
                        remote = self.client.create_run(local.spec)
                    except Exception:
                        with self.database.transaction() as conn:
                            record_error(
                                conn, run_id, "dispatcher_create_error", create_error=True
                            )
                        raise
            if local.status == "succeeded" and local.context.get("usage_sync_pending"):
                # The business result is already durable. The goal may have
                # closed, so billing must not depend on it still being active.
                with self.database.transaction() as conn:
                    _, current = lock_run(conn, run_id)
                    observe_run(conn, current, remote)
                return
            with self.database.connection() as conn:
                current_project = get_project(conn, local.project_id)
                latest = get_run(conn, run_id)
                preserve_quota = (
                    current_project.status is ProjectStatus.FAILED
                    and retain_quota_work(list_runs(conn, local.project_id))
                )
                work_active = self.scenarios.get(
                    current_project.project_type
                ).run_is_active(conn, current_project, latest)
            if (
                (
                    (
                        current_project.status is not ProjectStatus.ACTIVE
                    )
                    or not work_active
                    or environment_action == "destroy"
                )
                and remote.status.value not in {"succeeded", "yielded"}
                and latest.status not in {"succeeded", "result_committing"}
                and not (
                    (current_project.status is ProjectStatus.ACTIVE or preserve_quota)
                    and environment_action != "destroy"
                    and remote.status.value == "failed"
                    and remote.error_code == "model_quota_exhausted"
                )
                # A replay changes nothing; cleanup still sends explicit upgrades.
                and not (
                    environment_action is None
                    and remote.status.value == "cancelled"
                    and not any(a.environment_id for a in remote.attempts)
                )
            ):
                action = (
                    environment_action
                    or ("stop" if preserve_quota else None)
                    or (
                        "destroy"
                        if current_project.status is ProjectStatus.COMPLETED
                        and not retains_workspace(current_project)
                        else "stop"
                        if current_project.status is not ProjectStatus.ACTIVE
                        else "retain"
                    )
                )
                if getattr(getattr(latest.spec, "execution", None), "browser_access", None) is not None:
                    action = "retain"  # Shared environment closes once at project cleanup.
                remote = self.client.cancel_run(
                    run_id, "Project is not active", environment_action=action
                )
            with self.database.transaction() as conn:
                project, current = lock_run(conn, run_id)
                if (
                    current.status not in TERMINAL_STATUSES
                    and current.status != "result_committing"
                    and remote.status.value in {"failed", "cancelled"}
                ):
                    self.scenarios.get(project.project_type).release_run(
                        conn, project, current
                    )
                observe_run(conn, current, remote)

    def pause_project(self, project_id: str):
        # Persist admission gate immediately, even when a create request is in flight.
        with self.database.transaction() as conn:
            project = get_project(conn, project_id, lock=True)
            if project.status not in {
                ProjectStatus.ACTIVE,
                ProjectStatus.INITIALIZING,
                ProjectStatus.VERIFYING,
                ProjectStatus.PAUSED,
                ProjectStatus.WAITING,
            }:
                raise RunConflict("terminal Project cannot be paused")
            set_status(conn, project_id, ProjectStatus.PAUSED)
        try:
            self.cleanup_project(project_id, destroy=False)
        except Exception:
            # The admission gate is durable; external cleanup is retried by tick().
            LOG.warning("pause cleanup deferred project=%s", project_id)

    def _sync_terminal_runs_for_deletion(
        self, project_id: str, runs: list[ProjectRun]
    ) -> set[str]:
        """Observe terminal history in bulk while holding the Project lock."""
        candidates = [
            run
            for run in runs
            if run.status in {"succeeded", "yielded"}
            and not environment_final(run)
            and run.task_kind not in self.results.run_kinds
        ]
        if not candidates:
            return set()
        remote = {
            run.id: run for run in self.client.get_runs([r.run_id for r in candidates])
        }
        handled = set()
        observations = []
        for local in candidates:
            observed = remote.get(local.run_id)
            if observed is None:
                handled.add(local.run_id)  # A missing terminal Run stays terminal.
            elif observed.status.value in {"succeeded", "yielded"}:
                # The ordinary sync path only observes these remote terminal states.
                observations.append((local, observed))
                handled.add(local.run_id)
        if observations:
            # Record any late environment handles before the cleanup pass reads them.
            with self.database.transaction() as conn:
                get_project(conn, project_id, lock=True)
                for local, observed in observations:
                    observe_run(conn, local, observed)
        return handled

    def cleanup_project(
        self,
        project_id: str,
        *,
        destroy: bool,
        preserve_quota: bool = False,
        action_budget: int | None = None,
        resume_at: tuple[str, str | None] | None = None,
    ):
        """Clean one terminal project. Returns ``(leftover, actions)``.

        ``leftover`` is ``None`` when the project is finished, or a resume token
        ``("run", run_id)`` / ``("env", environment_id)`` when ``action_budget`` ran out.
        Pause and delete pass no budget and always finish.
        """
        with self.locks.for_project(project_id):
            with self.database.connection() as conn:
                project = get_project(conn, project_id)
                if project.status in {ProjectStatus.ACTIVE, ProjectStatus.VERIFYING}:
                    raise RunConflict("cannot clean up an active Project")
                runs = list_runs(conn, project_id, include_reports=True)
                if preserve_quota and (retains_workspace(project) or retain_quota_work(runs)):
                    destroy = False
                shared_browser = any(
                    getattr(
                        getattr(getattr(run, "spec", None), "execution", None),
                        "browser_access", None,
                    ) is not None
                    for run in runs
                )
            spent = 0

            def take():
                nonlocal spent
                if action_budget is not None and spent >= action_budget:
                    return False
                spent += 1
                return True

            def covered(run):
                # Without destroy, an in-flight report keeps its own lifecycle.
                return destroy or run.task_kind != "report"

            syncing = not (resume_at and resume_at[0] == "env")
            pending = [run for run in runs if covered(run)]
            if resume_at and resume_at[0] == "run":
                index = next(
                    (i for i, run in enumerate(pending) if run.run_id == resume_at[1]),
                    None,
                )
                pending = pending if index is None else pending[index:]
            if syncing:
                synced = (
                    self._sync_terminal_runs_for_deletion(project_id, pending)
                    if destroy and action_budget is None
                    else set()
                )
                for run in pending:
                    if environment_final(run):
                        continue
                    needs_sync = run.status == "result_committing" or (
                        run.status not in TERMINAL_STATUSES
                        or not run.environment_id
                        or destroy
                    )
                    if not needs_sync:
                        continue
                    if not take():
                        return ("run", run.run_id), spent
                    if run.run_id in synced:
                        continue
                    if run.status == "result_committing":
                        self.results.recover_run(run.run_id)
                    else:
                        self.sync_run(
                            run.run_id,
                            environment_action="retain" if shared_browser else "destroy" if destroy else "stop",
                        )
            with self.database.connection() as conn:
                runs = list_runs(conn, project_id, include_reports=True)
            if any(run.status not in TERMINAL_STATUSES and covered(run) for run in runs):
                raise RunConflict("Project has nonterminal Runs; retry cleanup")
            environment_ids = sorted(
                {run.environment_id for run in runs if run.environment_id}
            )
            # Manual login can provision the project environment before its first Run.
            if "project_browser" in project.capabilities and not any(
                r.environment_id for r in runs if r.task_kind != "report"
            ):
                prepared_id = self.client.browser_environment(project_id)
                if prepared_id and prepared_id not in environment_ids:
                    environment_ids.append(prepared_id)
            if resume_at and resume_at[0] == "env" and resume_at[1] in environment_ids:
                environment_ids = environment_ids[environment_ids.index(resume_at[1]) :]
            # An in-flight report owns the retained workspace until it
            # finishes or is explicitly cancelled by project deletion.
            if environment_ids and any(
                run.task_kind == "report"
                and run.status in PENDING_STATUSES
                for run in runs
            ):
                return ("env", environment_ids[0]), spent
            for environment_id in environment_ids:
                if not take():
                    return ("env", environment_id), spent
                # Query state to avoid repeated destroy/stop calls on every tick.
                environment = self.client.get_environment(environment_id)
                if environment.state.value == "destroyed":
                    continue
                if not take():
                    return ("env", environment_id), spent
                if destroy:
                    self.client.destroy_environment(environment_id)
                elif environment.state.value != "stopped":
                    self.client.stop_environment(environment_id)
            with self.database.transaction() as conn:
                project = get_project(conn, project_id, lock=True)
                self.scenarios.get(project.project_type).pause_project(conn, project)
            return None, spent

    def delete_project(self, project_id: str):
        with self.database.transaction() as conn:
            project = get_project(conn, project_id, lock=True)
            if project.status in {
                ProjectStatus.ACTIVE,
                ProjectStatus.INITIALIZING,
                ProjectStatus.VERIFYING,
            }:
                set_status(conn, project_id, ProjectStatus.PAUSED)
        with self.locks.for_project(project_id):
            self.cleanup_project(project_id, destroy=True)
            with self.database.connection() as conn:
                completed = list(
                    conn.scalars(
                        select(project_runs.c.run_id).where(
                            project_scope(conn, project_runs.c.project_id),
                            project_runs.c.project_id == project_id,
                            project_runs.c.status == "succeeded",
                        )
                    )
                )
            if completed and any(
                remote.status.value not in TERMINAL_STATUSES
                for remote in self.client.get_runs(completed)
            ):
                raise RunConflict(
                    "wait for Dispatcher callback acknowledgement before deleting"
                )
            with self.database.transaction() as conn:
                project = get_project(conn, project_id, lock=True)
                after_delete = delete_project(
                    conn, self.scenarios.get(project.project_type), project
                )
            if callable(after_delete):
                after_delete()

    def events(
        self, project_id: str, run_id: str, *, since: int = 0, limit: int = 2000
    ) -> list[dict]:
        with self.database.connection() as conn:
            get_project(conn, project_id)
            run = get_run(conn, run_id)
            if run.project_id != project_id:
                raise ProjectNotFound("Run is not owned by this Project")
        if since < 0:
            raise ValueError("event cursor must be nonnegative")
        try:
            return self.client.get_events(run_id, since=since, limit=limit)
        except httpx.HTTPStatusError as exc:
            # The local identity is published before Dispatcher admission. A
            # rejected or not-yet-created Run has no remote trajectory to read.
            if (
                exc.response.status_code != 404
                or run.environment_id is not None
                or run.status not in {"queued", "create_error", "cancelled", "failed"}
            ):
                raise
            return []
