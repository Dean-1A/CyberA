from __future__ import annotations

import logging
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor, wait

from agent_dispatcher.callbacks import CallbackDelivery
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.runs.cancellation import RunCancellation
from agent_dispatcher.runs.executor import RunExecutor
from agent_dispatcher.runs.models import ClaimedRun
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes import ExecutionRuntime

LOG = logging.getLogger(__name__)

PROBE_POLL_SECONDS = 15


class DispatcherDaemon:
    def __init__(
        self,
        service: RunService,
        config: DispatcherConfig,
        runtime: ExecutionRuntime,
        *,
        callbacks: CallbackDelivery | None = None,
    ) -> None:
        self.service = service
        self.config = config
        self.runtime = runtime
        self.callbacks = callbacks or CallbackDelivery(service, config)
        self.executor = RunExecutor(service, config, runtime)
        self._pool_size = self._key_parallelism()
        self.pool = ThreadPoolExecutor(
            max_workers=self._pool_size,
            thread_name_prefix="agent-run",
        )
        self.replica_id = f"{config.deployment_id}-{uuid.uuid4().hex[:12]}"
        self.futures: dict[Future[str], tuple[ClaimedRun, RunCancellation]] = {}
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.probe_thread: threading.Thread | None = None
        self._saturation_logged = False

    def _key_parallelism(self) -> int:
        # Thread count follows configured Key quotas; it is not another admission limit.
        return max(
            1,
            sum(
                key["concurrency_limit"]
                for key in self.service.pool.registry.snapshot.keys.values()
                if key["enabled"]
            ),
        )

    def _resize_pool(self) -> None:
        size = self._key_parallelism()
        if size == self._pool_size:
            return
        previous = self.pool
        self.pool = ThreadPoolExecutor(max_workers=size, thread_name_prefix="agent-run")
        self._pool_size = size
        previous.shutdown(wait=False)  # Existing work drains; no Run is cancelled.

    def start(self) -> None:
        if self.thread is not None:
            return
        self.thread = threading.Thread(
            target=self.run, name="dispatcher-daemon", daemon=True
        )
        self.thread.start()
        # Probes make network calls; keep them off the claiming thread.
        self.probe_thread = threading.Thread(
            target=self.probe_loop, name="dispatcher-gateway-probe", daemon=True
        )
        self.probe_thread.start()

    def probe_loop(self) -> None:
        from agent_dispatcher.llm.gateway_probe import run_probes

        while not self.stop_event.is_set():
            try:
                run_probes(self.service.pool)
            except Exception as exc:  # noqa: BLE001 - a failed pass must not end probing
                LOG.error("gateway probe pass failed; will retry (%s)", type(exc).__name__)
            self.stop_event.wait(PROBE_POLL_SECONDS)

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - transient failures must not kill scheduling
                # Driver exceptions can contain SQL parameters or credentials.
                LOG.error("Dispatcher tick failed; will retry (%s)", type(exc).__name__)
            self.stop_event.wait(self.config.poll_interval_seconds)

    def tick(self) -> None:
        self._reap()
        self.service.pool.registry.refresh()
        self.service.pool.recover_direct()
        self._recover_pool()
        self.executor.browser.recover()
        try:
            self.callbacks.deliver_pending()
        except Exception:  # noqa: BLE001 - callback outage cannot stop claiming forever
            LOG.exception("callback delivery tick failed")
        self._resize_pool()
        while not self.stop_event.is_set():
            if self._executor_saturated():
                break
            claimed = self.service.claim_next(self.replica_id)
            if claimed is None:
                break
            # A Key may be added while this tick is claiming; do not queue a
            # newly permitted Run behind an executor sized for the old registry.
            self._resize_pool()
            cancellation = RunCancellation()
            future = self.pool.submit(self.executor.execute, claimed, cancellation)
            self.futures[future] = (claimed, cancellation)

    def _executor_saturated(self) -> bool:
        # A claim starts the provisioning lease and holds a Key slot before any
        # executor thread heartbeats it, so a claim queued behind a saturated
        # executor would expire unstarted. Keep such Runs queued instead.
        saturated = len(self.futures) >= self._pool_size
        if saturated and not self._saturation_logged:
            LOG.info(
                "executor saturated (%d in flight); deferring claims",
                len(self.futures),
            )
            self._saturation_logged = True
        elif not saturated and self._saturation_logged:
            LOG.info("executor available again; resuming claims")
            self._saturation_logged = False
        return saturated

    def _recover_pool(self) -> None:
        from datetime import timedelta

        from agent_dispatcher.persistence import utcnow

        now = utcnow()
        rows = lease_store.recovery_candidates(self.service.database, self.config.namespace, now)
        for row in rows:
            if row["state"] == "uncertain" and row["lease_expires_at"] > now:
                continue
            if not self.executor.confirm_lease_stop(
                row["run_id"], row["attempt"], recovery=True
            ):
                lease_store.defer_uncertain(self.service.database, self.config.namespace, row["run_id"], row["attempt"], now + timedelta(seconds=30))

        self.service.expire_leases()

    def close(self) -> None:
        self.stop_event.set()
        for _claimed, cancellation in list(self.futures.values()):
            cancellation.cancel("dispatcher is shutting down")
        if self.thread is not None:
            self.thread.join(timeout=30)
        if self.probe_thread is not None:
            self.probe_thread.join(timeout=30)
        wait(self.futures)  # Includes work draining from an earlier pool size.
        self.pool.shutdown(wait=True)
        self.callbacks.close()
        self.runtime.close()

    def _reap(self) -> None:
        for future, (claimed, _cancellation) in list(self.futures.items()):
            if not future.done():
                continue
            del self.futures[future]
            try:
                outcome = future.result()
            except Exception:  # noqa: BLE001 - one future cannot stop the daemon
                LOG.exception("agent future crashed run=%s", claimed.run_id)
            else:
                LOG.info(
                    "agent run finished run=%s outcome=%s", claimed.run_id, outcome
                )
