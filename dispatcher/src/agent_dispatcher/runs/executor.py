from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from importlib import resources
from threading import Event, Thread
from urllib.parse import quote

from dispatcher_contracts import (
    AttemptStatus,
    BudgetUsage,
    ResultSubmission,
    RunEvent,
)
from dispatcher_contracts.model_faults import ModelFault

from agent_dispatcher.agents import AgentDriver, PreparedWorker, driver_for
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.llm.faults import healthcheck_fault
from agent_dispatcher.llm.pool import PoolConfigError
from agent_dispatcher.runs.budget import BudgetObserver
from agent_dispatcher.runs.cancellation import RunCancellation
from agent_dispatcher.runs.models import ClaimedRun
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes import ExecutionRuntime, ProcessResult, RuntimeProcess
from agent_dispatcher.runtimes.base import WorkerProcessError
from agent_dispatcher.runtimes.pool_process import (
    PoolProcess,
    PoolProcessController,
    PoolSessionError,
    stop_receipt_matches,
)
from agent_dispatcher.sandbox_tools.result import (
    RESULT_SERVER_PATH,
    result_env,
    result_tool_definitions,
)

LOG = logging.getLogger(__name__)


class BudgetYielded(Exception):
    def __init__(self, usage: BudgetUsage, session: str | None):
        self.usage, self.session = usage, session


def worker_wall_timeout(spec):
    hard = spec.execution.timeout_seconds
    deadline = spec.correlation.labels.get("project_deadline_unix")
    if deadline is None:
        return hard
    remaining = int(float(deadline) - time.time())
    if remaining <= 0:
        raise WorkerProcessError("project_deadline", "Project execution time has expired")
    return min(hard, remaining) if hard is not None else remaining


class RunExecutor:
    def __init__(
        self,
        service: RunService,
        config: DispatcherConfig,
        runtime: ExecutionRuntime,
    ) -> None:
        self.service = service
        self.config = config
        self.runtime = runtime
        from agent_dispatcher.runs.browser import BrowserService

        self.browser = BrowserService(service, runtime)

    def execute(
        self,
        claimed: ClaimedRun,
        cancellation: RunCancellation | None = None,
    ) -> str:
        cancellation = cancellation or RunCancellation()
        profile = self.service.pool.profile(claimed)
        driver = driver_for(profile.driver)
        paths = RunPaths.for_attempt(claimed.run_id, claimed.attempt)
        environment = None
        provisioning_stop = Event()
        provisioning_thread = None
        try:
            worker_wall_timeout(claimed.spec)
            self._heartbeat_provisioning(claimed)
            # Blocking setup needs renewal before worker process polling starts.
            provisioning_thread = Thread(
                target=self._renew_provisioning,
                args=(claimed, cancellation, provisioning_stop),
                name=f"provisioning-lease:{claimed.run_id}",
                daemon=True,
            )
            provisioning_thread.start()
            if claimed.spec.correlation.task_kind == "report":
                labels = claimed.spec.correlation.labels
                try:
                    environment = self.runtime.reuse(
                        claimed.client_id, claimed.spec.runtime,
                        labels["report_environment_id"], labels["report_external_id"],
                    )
                except LookupError:
                    # The immutable report contract explicitly permits history
                    # recovery; never recreate or overwrite the original key.
                    history_runtime = claimed.spec.runtime.model_copy(update={
                        "environment_key": claimed.spec.runtime.environment_key + "/report-history",
                        "workspace": None,
                    })
                    environment = self.runtime.ensure(claimed.client_id, history_runtime)
            else:
                environment = self.runtime.ensure(claimed.client_id, claimed.spec.runtime)
            self.service.remember_environment(claimed, environment_id=environment.id)
            if self._recover_completed_result(claimed, environment, cancellation):
                return "result_pending_ack"
            if cancellation.reason is not None:
                return "cancelled"
            prior_session = self._prior_session(claimed)
            session_origin, session_ref = self._bind_session(
                claimed, environment, prior_session
            )
            paths, prepared = self._prepare(
                claimed, profile, driver, paths, prior_session, session_origin, session_ref
            )
            self._materialize(claimed, environment, paths, prepared, driver)
            self.service.bind_attempt(
                claimed,
                environment_id=environment.id,
                session_id=prepared.session_id or prior_session,
            )
            if prior_session:
                self.service.append_events(
                    claimed.run_id,
                    claimed.attempt,
                    claimed.token,
                    [
                        RunEvent(
                            seq=0,
                            kind="session_resumed",
                            content=json.dumps(
                                {"session": prior_session}, separators=(",", ":")
                            ),
                            model=driver.model_name(profile),
                            recorded_at=datetime.now(timezone.utc),
                        )
                    ],
                )
            if cancellation.reason is not None:
                return "cancelled"
            prepared = self._with_browser_access(claimed, environment, prepared)
            if cancellation.reason is not None:
                return "cancelled"
            unhealthy = self._healthcheck(
                claimed, environment, profile, driver, paths, cancellation
            )
            if unhealthy is not None:
                return unhealthy

            # Join before RUNNING so a late heartbeat cannot restore PROVISIONING.
            provisioning_stop.set()
            provisioning_thread.join()
            if cancellation.reason is not None:
                return "cancelled"
            result, session = self._run_worker(
                claimed,
                environment,
                paths,
                prepared,
                driver,
                cancellation,
                expected_session_id=session_ref["id"] if session_ref else None,
            )
            if cancellation.reason is not None:
                return "cancelled"
            if result is None:
                return self._fail(
                    claimed, "missing_result", "agent exited without a Result Tool call"
                )
            self.service.bind_attempt(
                claimed, environment_id=environment.id, session_id=session
            )
            self.service.record_result(
                claimed.run_id,
                claimed.attempt,
                claimed.token,
                f"submission-{claimed.run_id}-{claimed.attempt}",
                result,
            )
            return "result_pending_ack"
        except BudgetYielded as exc:
            if cancellation.reason is not None:
                return "cancelled"
            self.service.bind_attempt(
                claimed, environment_id=environment.id, session_id=exc.session
            )
            self.service.yield_attempt(claimed, exc.usage)
            return "yielded"
        except Exception as exc:  # noqa: BLE001 - one run must not kill the worker loop
            LOG.error(
                "run execution failed run=%s type=%s",
                claimed.run_id,
                type(exc).__name__,
            )
            try:
                return self._fail(
                    claimed,
                    exc.code
                    if isinstance(exc, WorkerProcessError)
                    else "executor_error",
                    str(exc),
                    retryable=not isinstance(exc, (PoolConfigError, PoolSessionError))
                    and getattr(exc, "code", None) != "project_deadline",
                )
            except Exception:  # noqa: BLE001 - the lease may already be gone
                return "lost_lease"
        finally:
            provisioning_stop.set()
            if provisioning_thread is not None:
                provisioning_thread.join()
            self._cleanup(claimed, environment)

    def _heartbeat_provisioning(self, claimed: ClaimedRun) -> None:
        self.service.heartbeat(
            claimed.run_id,
            claimed.attempt,
            claimed.token,
            status=AttemptStatus.PROVISIONING,
        )

    def _renew_provisioning(
        self, claimed: ClaimedRun, cancellation: RunCancellation, stop: Event
    ) -> None:
        interval = max(1.0, min(10.0, claimed.spec.execution.lease_seconds / 3))
        while not stop.wait(interval):
            if cancellation.reason is not None:
                return
            try:
                self._heartbeat_provisioning(claimed)
            except Exception as exc:  # noqa: BLE001 - lease loss stops execution
                cancellation.cancel(f"run lease lost: {exc}")
                return

    def _bind_session(
        self, claimed: ClaimedRun, environment, prior_session: str | None
    ) -> tuple[str | None, dict | None]:
        """Session origin for resumed or pooled Runs and the pool session file."""
        session_origin = (
            self._session_origin(claimed)
            if prior_session or claimed.llm_key_id
            else None
        )
        if not claimed.llm_key_id:
            return session_origin, None
        ref = self.service.pool.bind_session_environment(session_origin, environment)
        PoolProcessController(self.runtime).prepare_session(environment, ref)
        self.service.pool.session_initialized(session_origin, ref)
        return session_origin, ref

    def _prepare(
        self,
        claimed: ClaimedRun,
        profile,
        driver: AgentDriver,
        paths: RunPaths,
        prior_session: str | None,
        session_origin: str | None,
        session_ref: dict | None,
    ) -> tuple[RunPaths, PreparedWorker]:
        if session_origin:
            paths = replace(
                paths,
                work=RunPaths.for_attempt(session_origin, 1).work,
            )
        prepared = driver.prepare_execute(
            profile,
            paths,
            run_id=claimed.run_id,
            session_id=prior_session,
            **({"session_file": session_ref["path"]} if session_ref else {}),
        )
        from agent_dispatcher.runs.skills import skill_files

        prepared = replace(
            prepared,
            files={
                **prepared.files,
                **skill_files(
                    self.config.runtime_profiles[claimed.spec.runtime.profile].skills,
                    prepared.env.get("HOME", paths.home),
                ),
            },
        )
        if not session_origin:
            return paths, prepared
        # Resumed and pooled Runs share the origin attempt's HOME.
        session_home = RunPaths.for_attempt(session_origin, 1).home
        original_home = prepared.env.get("HOME", paths.home)
        return paths, replace(
            prepared,
            env={
                key: (
                    session_home + value.removeprefix(original_home)
                    if value.startswith(original_home)
                    else value
                )
                for key, value in prepared.env.items()
            },
            files={
                (
                    session_home + path.removeprefix(original_home)
                    if path.startswith(original_home)
                    else path
                ): content
                for path, content in prepared.files.items()
            },
        )

    def _with_browser_access(
        self, claimed: ClaimedRun, environment, prepared: PreparedWorker
    ) -> PreparedWorker:
        access = claimed.spec.execution.browser_access
        if access is None and claimed.spec.execution.identity_sessions is None:
            return prepared
        browser_env = {"AGENT_DISPATCHER_BROWSER_ACCESS": access or "none"}
        policy = claimed.spec.execution.identity_sessions
        if policy is not None:
            if access != "project":
                self.browser.register_identity(claimed)
            browser_env["AGENT_DISPATCHER_IDENTITY_SESSIONS"] = policy.model_dump_json()
        if access == "project":
            receipt = self.browser.acquire(claimed, environment)
            browser_env["AGENT_DISPATCHER_BROWSER_EPOCH"] = receipt["epoch"]
        return replace(prepared, env={**prepared.env, **browser_env})

    def _healthcheck(
        self,
        claimed: ClaimedRun,
        environment,
        profile,
        driver: AgentDriver,
        paths: RunPaths,
        cancellation: RunCancellation,
    ) -> str | None:
        """None when healthy, otherwise the failed attempt's executor state."""
        health = self._start(
            environment,
            claimed=claimed,
            command=driver.healthcheck(profile),
            env={**profile.env, "AGENT_DISPATCHER_RUN_ID": claimed.run_id},
            cwd=paths.work,
            timeout_seconds=claimed.spec.execution.healthcheck_timeout_seconds,
            idle_timeout_seconds=None,
        )
        health_result = self._wait_process(
            claimed,
            health,
            cancellation,
            heartbeat_status=AttemptStatus.PROVISIONING,
        )
        if health_result.returncode == 0:
            return None
        fault = healthcheck_fault(health_result.stdout, self.service.pool.redact)
        if (
            fault is None
            and not (health_result.stderr or "").strip()
            and not (health_result.stdout or "").strip()
        ):
            # The probe was killed before it could report (timeout kill, OOM):
            # record a canonical transport fault instead of an unclassifiable one.
            fault = ModelFault(
                kind="unknown",
                source="healthcheck",
                message="healthcheck produced no output (timeout kill or OOM)",
            )
        return self._fail(
            claimed,
            f"model_{fault.kind}" if fault else "worker_unhealthy",
            fault.model_dump_json()
            if fault
            else health_result.stderr or health_result.stdout,
        )

    def _cleanup(self, claimed: ClaimedRun, environment) -> None:
        """Stop proof, browser release and cancellation action; never raises."""
        if claimed.llm_key_id:
            try:
                self.confirm_lease_stop(claimed.run_id, claimed.attempt)
            except Exception:
                LOG.error("pool stop recovery deferred run=%s", claimed.run_id)
        if claimed.spec.execution.browser_access == "project" or claimed.spec.execution.identity_sessions is not None:
            try:
                self.browser.release(claimed.run_id, claimed.attempt)
            except Exception as exc:
                LOG.warning("browser release deferred run=%s error=%s",
                            claimed.run_id, type(exc).__name__)
        try:
            action = self.service.cancellation_action(claimed.run_id)
            if claimed.spec.execution.browser_access is not None:
                action = "retain"  # Only project-level environment cleanup may close the browser service.
        except Exception:  # noqa: BLE001 - cleanup lookup is best effort
            action = None
            LOG.exception(
                "failed to read cancellation environment action run=%s",
                claimed.run_id,
            )
        if environment is not None and action in {"stop", "destroy"}:
            try:
                if action == "destroy":
                    self.runtime.destroy(environment)
                    if claimed.llm_key_id:
                        self.confirm_lease_stop(claimed.run_id, claimed.attempt)
                else:
                    self.runtime.stop(environment)
                    if claimed.llm_key_id:
                        self.confirm_lease_stop(claimed.run_id, claimed.attempt)
            except Exception:  # noqa: BLE001 - keep cancellation terminal
                LOG.exception(
                    "failed to apply cancellation environment action run=%s action=%s",
                    claimed.run_id,
                    action,
                )

    def _run_worker(
        self,
        claimed: ClaimedRun,
        environment,
        paths: RunPaths,
        prepared: PreparedWorker,
        driver: AgentDriver,
        cancellation: RunCancellation,
        expected_session_id: str | None = None,
    ) -> tuple[ResultSubmission | None, str | None]:
        self._write_files(environment, prepared.files)
        parser = driver.event_parser(
            prepared.session_id,
            redact_data=self.service.pool.redact_data if claimed.llm_key_id else None,
        )
        published_session = prepared.session_id
        budget = BudgetObserver(self.service, claimed, cancellation, paths.root)

        def publish_output(stdout: str, stderr: str) -> None:
            nonlocal published_session
            events = parser.feed(stdout, stderr)
            budget.observe(events)
            if (
                expected_session_id
                and parser.session_id
                and parser.session_id != expected_session_id
            ):
                raise PoolSessionError("pool session UUID changed during execution")
            if self._publish_worker_events(claimed, driver, events):
                parser.acknowledge(len(events))
            if parser.session_id and parser.session_id != published_session:
                self.service.bind_attempt(
                    claimed,
                    environment_id=environment.id,
                    session_id=parser.session_id,
                )
                published_session = parser.session_id

        self.service.heartbeat(
            claimed.run_id, claimed.attempt, claimed.token, status=AttemptStatus.RUNNING
        )
        env = {
            **prepared.env,
            **result_env(claimed.run_id, paths),
            "AGENT_DISPATCHER_ATTEMPT": str(claimed.attempt),
            **self._approval_env(claimed),
            **self._live_env(claimed),
            **self._graph_only_env(claimed),
            **budget.env(),
        }
        process = self._start(
            environment,
            claimed=claimed,
            command=prepared.command,
            env={**env, **driver.run_env(claimed.spec, env)},
            cwd=paths.work,
            timeout_seconds=worker_wall_timeout(claimed.spec),
            idle_timeout_seconds=claimed.spec.execution.idle_timeout_seconds,
        )
        process_result = self._wait_process(
            claimed,
            process,
            cancellation,
            heartbeat_status=AttemptStatus.RUNNING,
            on_output=publish_output,
            should_stop=budget.overdue,
        )
        final_events = parser.finish()
        budget.observe(final_events)
        if self._publish_worker_events(claimed, driver, final_events):
            parser.acknowledge(len(final_events))
        session = parser.session_id
        if cancellation.reason is not None:
            return None, session
        raw = self._read_completed_artifact(claimed, environment, paths.result)
        # Parse before reading optional telemetry: a transient budget read failure
        # must not discard a durable, valid terminal submission.
        submission = ResultSubmission.model_validate_json(raw) if raw and raw.strip() else None
        if budget.enabled:
            try:
                marker = self._read_completed_artifact(claimed, environment, budget.path)
            except WorkerProcessError:
                if submission is None:
                    raise
                LOG.warning("budget artifact unavailable; preserving result run=%s", claimed.run_id)
                marker = None
            budget.settle(marker, has_result=bool(raw and raw.strip()))
        if not raw or not raw.strip():
            fault = parser.state.get("model_fault")
            if fault:
                raise WorkerProcessError(f"model_{fault.kind}", fault.model_dump_json())
            if budget.usage and budget.usage.yield_reason:
                raise BudgetYielded(budget.usage, session)
            if process_result.returncode != 0 or process_result.timed_out:
                raise WorkerProcessError(
                    "worker_timeout"
                    if process_result.timed_out
                    else "worker_process_failed",
                    f"Agent exited with return code {process_result.returncode}"
                    + (
                        f": {process_result.stderr[-4000:]}"
                        if process_result.stderr
                        else ""
                    ),
                )
            return None, session
        return submission, session

    def _read_completed_artifact(self, claimed, environment, path):
        """Retry only read-only collection, never execute the Agent again here."""
        for attempt in range(3):
            try:
                return self.runtime.read_text(environment, path)
            except Exception as exc:  # noqa: BLE001 - bounded, read-only transport recovery
                LOG.warning(
                    "artifact read retry run=%s attempt=%s read=%s path=%s error=%s",
                    claimed.run_id, claimed.attempt, attempt + 1, path, type(exc).__name__,
                )
                if attempt == 2:
                    detail = self.service.pool.redact(str(exc))[:2000]
                    raise WorkerProcessError(
                        "result_collection_failed", f"Could not collect {path}: {detail}"
                    ) from exc
                self.service.heartbeat(claimed.run_id, claimed.attempt, claimed.token)
                time.sleep(0.25 * (attempt + 1))

    def _recover_completed_result(self, claimed, environment, cancellation):
        """Recover only this frozen Run's failed attempt, with matching environment.

        A transcript's accepted:true is not a result. Read the durable submission
        and pass it through normal schema/callback validation. Pool executions
        additionally need a matching stop receipt before any previous file is used.
        """
        if claimed.attempt <= 1 or cancellation.reason is not None:
            return False
        previous = self.service.get(claimed.run_id).attempts
        for attempt in reversed(previous):
            if attempt.attempt >= claimed.attempt:
                continue
            if attempt.error_code == "callback_rejected":
                break  # Never replay an older payload past a business rejection.
            if (
                attempt.status != AttemptStatus.FAILED
                or attempt.environment_id != environment.id
                or attempt.finished_at is None
                or attempt.error_code not in {
                    "result_collection_failed", "worker_transport_error", "executor_error"
                }
            ):
                continue
            lease = self.service.pool.lease(claimed.run_id, attempt.attempt)
            if lease:
                ref = lease.get("process_ref") or {}
                if (
                    lease["state"] != "released"
                    or ref.get("environment_id") != environment.id
                    or not stop_receipt_matches(ref, ref.get("receipt"))
                ):
                    continue
            elif attempt.error_code != "result_collection_failed":
                continue  # Other failures do not prove that a legacy process exited.
            raw = self._read_completed_artifact(
                claimed, environment, RunPaths.for_attempt(claimed.run_id, attempt.attempt).result
            )
            if not raw or not raw.strip():
                continue
            result = ResultSubmission.model_validate_json(raw)
            if cancellation.reason is not None:
                return False
            self.service.bind_attempt(
                claimed, environment_id=environment.id, session_id=attempt.session_id
            )
            self.service.record_result(
                claimed.run_id, claimed.attempt, claimed.token,
                f"submission-{claimed.run_id}-{claimed.attempt}", result,
            )
            LOG.warning(
                "Recovered durable result without model execution run=%s source_attempt=%s attempt=%s",
                claimed.run_id, attempt.attempt, claimed.attempt,
            )
            return True
        return False

    def _publish_worker_events(
        self,
        claimed: ClaimedRun,
        driver: AgentDriver,
        events: list[RunEvent],
    ) -> bool:
        if not events:
            return True
        model = driver.model_name(self.service.pool.profile(claimed))
        enriched = [
            event.model_copy(update={"model": event.model or model}) for event in events
        ]
        try:
            self.service.append_events(
                claimed.run_id,
                claimed.attempt,
                claimed.token,
                enriched,
            )
        except Exception:  # noqa: BLE001 - retry the pending batch on the next drain
            LOG.warning("could not append events run=%s", claimed.run_id)
            return False
        return True

    def _materialize(
        self,
        claimed: ClaimedRun,
        environment,
        paths: RunPaths,
        prepared: PreparedWorker,
        driver: AgentDriver,
    ) -> None:
        package = resources.files("agent_dispatcher.sandbox_tools.result")
        files = {
            RESULT_SERVER_PATH: package.joinpath("server.py").read_text(
                encoding="utf-8"
            ),
            paths.prompt: claimed.spec.prompt.text,
            f"{paths.work}/.dispatcher-keep": "",
            paths.tools: result_tool_definitions(claimed.spec),
            **driver.runtime_files(
                paths,
                run_id=claimed.run_id,
            ),
            **prepared.files,
        }
        if agents_md := driver.agents_md_path(prepared):
            # Empty content clears instructions left by a previous Run in a
            # resumed session.
            files[agents_md] = claimed.spec.prompt.agents_md or ""
        self._write_files(environment, files)

    def _approval_env(self, claimed: ClaimedRun) -> dict[str, str]:
        if not claimed.spec.approval_profile:
            return {}
        if not claimed.approval_token or not self.config.runtime_public_url:
            raise RuntimeError("approval-enabled run has no runtime approval channel")
        return {
            "AGENT_DISPATCHER_APPROVAL_BASE_URL": (
                f"{self.config.runtime_public_url.rstrip('/')}/v1/runtime/approvals"
            ),
            "AGENT_DISPATCHER_APPROVAL_TOKEN": claimed.approval_token,
        }

    def _graph_only_env(self, claimed: ClaimedRun) -> dict[str, str]:
        if claimed.spec.correlation.task_kind != "decide":
            return {}
        return {"AGENT_DISPATCHER_GRAPH_ONLY": "1"}

    def _live_env(self, claimed):
        if not claimed.tool_token or not self.config.runtime_public_url:
            return {}
        return {
            "AGENT_DISPATCHER_WORKER_BASE_URL": f"{self.config.runtime_public_url.rstrip('/')}/v1/runtime/runs/{quote(claimed.run_id, safe='')}",
            "AGENT_DISPATCHER_WORKER_TOKEN": claimed.tool_token,
            "AGENT_DISPATCHER_ATTEMPT": str(claimed.attempt),
            "AGENT_DISPATCHER_LIVE_TOOLS": json.dumps(
                [tool.model_dump(mode="json") for tool in claimed.spec.live_tools]
            ),
        }

    def _write_files(self, environment, files: dict[str, str]) -> None:
        for path, content in files.items():
            self.runtime.write_text(environment, path, content)

    def _start(
        self,
        environment,
        *,
        claimed: ClaimedRun,
        command: list[str],
        env: dict[str, str],
        cwd: str,
        timeout_seconds: int | None,
        idle_timeout_seconds: int | None,
    ) -> RuntimeProcess:
        if claimed.llm_key_id:
            controller = PoolProcessController(self.runtime)
            ref = controller.prepare(environment)
            if not self.service.pool.mark_process(claimed, environment.id, ref):
                raise RuntimeError("pool launch is fenced")
            process = PoolProcess(
                controller,
                environment,
                ref,
                command=command,
                env=env,
                cwd=cwd,
                timeout_seconds=timeout_seconds,
                idle_timeout_seconds=idle_timeout_seconds,
            )
            process.start()
            self._persist_process(claimed, process)
            return process
        process = self.runtime.start_process(
            environment,
            command=command,
            env=env,
            cwd=cwd,
            timeout_seconds=timeout_seconds,
            idle_timeout_seconds=idle_timeout_seconds,
        )
        process.start()
        return process

    def _wait_process(
        self,
        claimed: ClaimedRun,
        process: RuntimeProcess,
        cancellation: RunCancellation,
        *,
        heartbeat_status: AttemptStatus,
        on_output: Callable[[str, str], None] | None = None,
        should_stop: Callable[[], str | None] | None = None,
    ) -> ProcessResult:
        cancellation.attach(process)
        interval = max(1.0, min(10.0, claimed.spec.execution.lease_seconds / 3))
        if on_output is not None:
            interval = min(interval, 1.0)
        try:
            while True:
                finished = process.wait(interval)
                if isinstance(process, PoolProcess):
                    self._persist_process(claimed, process)
                if on_output is not None:
                    stdout, stderr = process.drain_output()
                    if stdout or stderr:
                        try:
                            on_output(stdout, stderr)
                        except Exception:
                            process.cancel("output observer failed")
                            raise
                if finished:
                    break
                if cancellation.reason is not None:
                    process.cancel(cancellation.reason)
                    break
                if should_stop is not None and (reason := should_stop()):
                    process.cancel(reason)
                    break
                try:
                    self.service.heartbeat(
                        claimed.run_id,
                        claimed.attempt,
                        claimed.token,
                        status=heartbeat_status,
                    )
                except Exception as exc:  # noqa: BLE001 - loss is a cancellation signal
                    cancellation.cancel(f"run lease lost: {exc}")
                    break
            result = process.finish(timeout=15)
            if isinstance(process, PoolProcess):
                self._persist_process(claimed, process)
            if on_output is not None and (result.stdout or result.stderr):
                try:
                    on_output(result.stdout, result.stderr)
                except Exception:
                    process.cancel("output observer failed")
                    raise
            return result
        finally:
            cancellation.attach(None)

    def _persist_process(self, claimed, process):
        lease_store.persist_process(self.service.database, self.config.namespace, claimed.run_id, claimed.attempt, process.durable_ref())

    def confirm_lease_stop(
        self, run_id: str, attempt: int, *, recovery: bool = False
    ) -> bool:
        row = self.service.pool.close_launches(run_id, attempt, recovery=recovery)
        if not row:
            return False
        confirmed = (
            row["process_ref"] is None
        )  # DB fence proves no launch was authorized.
        receipt = None
        error = "process_receipt_unavailable"
        if row["process_ref"]:
            ref = row["process_ref"]
            if ref.get("environment_id") != row["environment_id"]:
                error = "process_environment_identity_mismatch"
            else:
                if stop_receipt_matches(ref, ref.get("receipt")):
                    receipt = ref["receipt"]
                else:
                    try:
                        environment = self.runtime.handle(row["environment_id"])
                        receipt = PoolProcessController(self.runtime).confirm_stop(
                            environment, ref
                        )
                    except Exception as exc:
                        error = f"process_proof:{type(exc).__name__}"
                if receipt is None:
                    prove_destroyed = getattr(
                        self.runtime, "confirm_environment_destroyed", None
                    )
                    if prove_destroyed is not None:
                        try:
                            proof = prove_destroyed(ref)
                            if (
                                isinstance(proof, dict)
                                and proof.get("state") == "stopped"
                                and proof.get("proof") == "container_deleted"
                                and proof.get("nonce") == ref.get("nonce")
                                and proof.get("environment") == ref.get("external_id")
                                and proof.get("environment_id") == row["environment_id"]
                                and proof.get("backend_identity")
                                == ref.get("backend_identity")
                                and proof.get("namespace")
                                == self.service.pool.config.namespace
                            ):
                                receipt = proof
                        except Exception as exc:
                            error = f"container_proof:{type(exc).__name__}"
                if receipt is None:
                    prove_stopped = getattr(self.runtime, "confirm_environment_stopped", None)
                    if prove_stopped is not None:
                        try:
                            proof = prove_stopped(ref)
                            if (
                                isinstance(proof, dict)
                                and proof.get("state") == "stopped"
                                and proof.get("proof") == "container_stopped"
                                and proof.get("nonce") == ref.get("nonce")
                                and proof.get("environment") == ref.get("external_id")
                                and proof.get("environment_id") == row["environment_id"]
                                and proof.get("namespace") == self.service.pool.config.namespace
                                and proof.get("backend_identity") == ref.get("backend_identity")
                                and isinstance(ref.get("identity"), dict)
                                and all(proof.get(k) == ref["identity"].get(k) for k in ("pid", "starttime", "boot_id"))
                            ):
                                receipt = proof
                        except Exception as exc:
                            error = f"stopped_container_proof:{type(exc).__name__}"
                confirmed = receipt is not None
        released = self.service.pool.stopped(
            run_id,
            attempt,
            confirmed=confirmed,
            receipt=receipt,
            error=None if confirmed else error,
        )
        if not confirmed:
            LOG.error(
                "LLM slot uncertain run=%s attempt=%s reason=%s; stop proof required",
                run_id,
                attempt,
                error,
            )
        return released

    def _prior_session(self, claimed: ClaimedRun) -> str | None:
        run = self.service.get(claimed.run_id)
        previous = [item for item in run.attempts if item.attempt < claimed.attempt]
        if previous:
            return previous[-1].session_id
        parent = claimed.spec.resume_session_from
        if not parent:
            return None
        resumed = self.service.last_session(parent, client_id=claimed.client_id)
        return resumed[1] if resumed else None

    def _session_origin(self, claimed: ClaimedRun) -> str:
        """The Run whose first attempt created this Pi session.

        A coding-agent session is bound to both HOME and cwd. Following only the
        immediate parent moves a chained retry to a different project directory,
        which makes non-interactive Pi ask whether it should fork and then exit.
        """
        origin = claimed.run_id
        parent = claimed.spec.resume_session_from
        seen = {claimed.run_id}
        while parent:
            if parent in seen:
                raise RuntimeError("resume_session_from contains a cycle")
            seen.add(parent)
            origin = parent
            parent = self.service.spec(
                parent, client_id=claimed.client_id
            ).resume_session_from
        return origin

    def _fail(
        self,
        claimed: ClaimedRun,
        code: str,
        detail: str,
        *,
        retryable: bool = True,
    ) -> str:
        run = self.service.fail_attempt(
            claimed,
            error_code=code,
            detail=detail,
            retryable=retryable,
        )
        return run.status.value
