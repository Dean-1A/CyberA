"""Project browser service relay and browser control, independent of Agent processes."""

from __future__ import annotations

import json
import logging
import time

import httpx
from dispatcher_contracts import AgentRunSpecV1
from sqlalchemy import select, update

from agent_dispatcher.callbacks.outbox import callback_ref
from agent_dispatcher.persistence import (
    agent_run_attempts,
    agent_runs,
    environments,
    utcnow,
)
from agent_dispatcher.runs import rows as run_rows
from agent_dispatcher.runs.rows import (
    ACTIVE_ATTEMPT_STATUSES,
    DispatcherConflict,
    DispatcherStateError,
)
from agent_dispatcher.runtimes.managed import ManagedExecutionRuntime

LOG = logging.getLogger(__name__)


class BrowserService:
    def __init__(self, service, runtime):
        self.service, self.runtime = service, runtime

    @staticmethod
    def require_access(spec):
        if (
            spec.execution.browser_access != "project"
            or spec.correlation.task_kind != "execute"
        ):
            raise DispatcherStateError("project browser is not enabled for this Run")

    def _attempt(self, conn, run_id, attempt):
        run_rows.run_row(
            conn, run_id, self.service.config.namespace
        )  # Namespace ownership, including cleanup.
        row = run_rows.find_attempt(conn, run_id, attempt)
        if row is None:
            raise DispatcherConflict("browser attempt does not exist")
        return row

    def _save(self, conn, run_id, attempt, state):
        conn.execute(
            update(agent_run_attempts)
            .where(
                agent_run_attempts.c.run_id == run_id,
                agent_run_attempts.c.attempt == attempt,
            )
            .values(browser_json=json.dumps(state))
        )

    def _request(self, environment, project_id, run_id, attempt, operation, **kwargs):
        command = {
            **kwargs,
            "operation": operation,
            "project_id": project_id,
            "run_id": run_id,
            "attempt": attempt,
        }
        response = self.runtime.browser_request(
            environment,
            {key: value for key, value in command.items() if value is not None},
        )
        if response.get("ok") is not True:
            error = response.get("error") or {}
            # The browser service returns bounded, credential-free diagnostics, not raw IPC output.
            raise DispatcherConflict(str(error.get("code") or "browser_unavailable"))
        return response.get("result")

    def project_environment(self, project_id, client_id):
        key = ManagedExecutionRuntime.key_hash(client_id, f"cyber-agent/{project_id}")
        with self.service.database.connection() as conn:
            return (
                conn.execute(
                    select(environments).where(
                        environments.c.namespace == self.service.config.namespace,
                        environments.c.client_id == client_id,
                        environments.c.runtime_kind == "docker",
                        environments.c.environment_key_sha256 == key,
                    )
                )
                .mappings()
                .one_or_none()
            )

    def gateway_identity(self, project_id, token, url):
        """Credentials for one gateway-injected request, never for a Worker.

        The browser service resolves the Run-bound grant; the Dispatcher then confirms the
        grant's attempt is still executing and its frozen policy covers it.
        """
        for client_id in self.service.config.clients:
            row = self.project_environment(project_id, client_id)
            if row is not None:
                break
        else:
            raise DispatcherConflict("not_holder")
        result = self._request(
            self.runtime.handle(row["id"], client_id), project_id,
            f"{project_id}/gateway/identity", 1, "identity_inject",
            arguments={"token": token, "url": url},
        )
        with self.service.database.connection() as conn:
            run = conn.execute(
                select(agent_runs).where(
                    agent_runs.c.namespace == self.service.config.namespace,
                    agent_runs.c.id == result["run_id"],
                )
            ).mappings().one_or_none()
            attempt = run_rows.find_attempt(conn, result["run_id"], result["attempt"]) if run else None
        if run is None or attempt is None or run["client_id"] != client_id:
            raise DispatcherConflict("not_holder")
        state = json.loads(attempt["browser_json"]) if attempt["browser_json"] else {}
        policy = AgentRunSpecV1.model_validate_json(run["spec_json"]).execution.identity_sessions
        if (
            attempt["status"] not in ACTIVE_ATTEMPT_STATUSES
            or state.get("released") is not False
            or policy is None
            or result["site"] not in policy.sites
            or result["account"] not in policy.accounts
        ):
            raise DispatcherConflict("not_holder")
        return {key: result[key] for key in (
            "site", "account", "version", "expires_at", "cookie", "authorization")}

    def prepare_project(self, project_id, client_id, body):
        config, spec = self.service.config, body.runtime
        profile = config.runtime_profiles.get(spec.profile)
        allowed = config.clients[client_id].runtime_profiles
        if (
            spec.environment_key != f"cyber-agent/{project_id}"
            or spec.kind != "docker"
            or (allowed is not None and spec.profile not in allowed)
            or not profile
            or profile.backend != spec.kind
            or profile.env.get("CYBER_AGENT_BROWSER_SERVICE") != "1"
            or profile.options.get("browser_state_volume") is not True
        ):
            raise DispatcherStateError("invalid project browser runtime")
        try:
            env = self.runtime.ensure(client_id, spec, preserve_existing=True)
        except ValueError as exc:
            raise DispatcherConflict(
                "cannot provision the pinned project environment"
            ) from exc
        run_id = f"{project_id}/login/{body.ticket}"
        # Only readiness is retried. Preparation may navigate the page.
        for attempt in range(20):
            try:
                status = self._request(env, project_id, run_id, 1, "status")
                break
            except DispatcherConflict as exc:
                if str(exc) != "transport_error" or attempt == 19:
                    raise
                time.sleep(0.1)
        if status.get("accounts") != ["A", "B"]:
            raise DispatcherConflict("browser_upgrade_required")
        return self._request(
            env,
            project_id,
            run_id,
            1,
            "prepare",
            request_id=body.ticket,
            arguments={
                "account": body.account,
                "independent": body.independent,
                "ticket": body.ticket,
                "expires_at": body.expires_at,
                "entry_url": str(body.entry_url),
            },
        )

    def project_input(self, project_id, client_id, run_id, call):
        row = self.project_environment(project_id, client_id)
        if (
            not row
            or not run_id.startswith(project_id + "/")
            or call.operation not in {"status", "human", "handback"}
            or not call.epoch
            or not call.arguments.get("ticket")
            or call.arguments.get("account") not in ("A", "B")
        ):
            raise DispatcherConflict("invalid project browser session")
        result = self._request(
            self.runtime.handle(row["id"], client_id),
            project_id,
            run_id,
            call.attempt,
            call.operation,
            epoch=call.epoch,
            request_id=call.request_id,
            arguments=call.arguments,
        )
        if call.operation == "status":
            # Browser service status is process-wide; the project endpoint must narrow it
            # to the caller's exact operator ticket before returning any fields.
            identity = {
                "project_id": project_id,
                "run_id": run_id,
                "attempt": call.attempt,
                "epoch": call.epoch,
                "human_account": call.arguments["account"],
                "human_ticket": call.arguments["ticket"],
            }
            if not isinstance(result, dict) or any(
                result.get(field) != expected for field, expected in identity.items()
            ):
                raise DispatcherConflict("not_holder")
        return result

    def register_identity(self, claimed):
        """Persist cleanup intent before the worker can create independent contexts."""
        with self.service.database.transaction() as conn:
            run = run_rows.run_row(conn, claimed.run_id, self.service.config.namespace)
            row = run_rows.worker_attempt(conn, run, claimed.attempt, utcnow())
            state = json.loads(row["browser_json"]) if row["browser_json"] else None
            if state and state.get("released"):
                raise DispatcherConflict("browser attempt has already released control")
            if state is None:
                self._save(conn, claimed.run_id, claimed.attempt, {"identity_sessions": True, "released": False})

    def acquire(self, claimed, environment):
        """Persist intent before IPC so a lost claim reply remains recoverable."""
        spec = claimed.spec
        self.require_access(spec)
        with self.service.database.transaction() as conn:
            run = run_rows.run_row(conn, claimed.run_id, self.service.config.namespace)
            row = run_rows.worker_attempt(conn, run, claimed.attempt, utcnow())
            state = json.loads(row["browser_json"]) if row["browser_json"] else None
            if state and state.get("released"):
                raise DispatcherConflict("browser attempt has already released control")
            reservation = state or {"released": False}
            if state is None:
                self._save(conn, claimed.run_id, claimed.attempt, reservation)
        # A new container may not have bound its private socket yet. Only this
        # idempotent control claim is retried; page actions are never replayed.
        startup = 0
        while True:
            try:
                result = self._request(
                    environment,
                    spec.correlation.project_id,
                    claimed.run_id,
                    claimed.attempt,
                    "claim",
                )
                break
            except DispatcherConflict as exc:
                if str(exc) == "operator_preparing":
                    # Provisioning heartbeat continues; cancellation/expiry ends the wait.
                    with self.service.database.connection() as conn:
                        run = run_rows.run_row(
                            conn, claimed.run_id, self.service.config.namespace
                        )
                        run_rows.worker_attempt(conn, run, claimed.attempt, utcnow())
                    time.sleep(1)
                    continue
                startup += 1
                if str(exc) != "transport_error" or startup >= 20:
                    raise
                time.sleep(0.1)
        if (
            not isinstance(result, dict)
            or not result.get("epoch")
            or not result.get("session_id")
        ):
            raise DispatcherStateError("browser claim returned an invalid receipt")
        with self.service.database.transaction() as conn:
            run = run_rows.run_row(conn, claimed.run_id, self.service.config.namespace)
            current = run_rows.worker_attempt(conn, run, claimed.attempt, utcnow())
            if current["browser_json"] != json.dumps(reservation):
                raise DispatcherConflict(
                    "browser reservation changed while acquiring control"
                )
            self._save(
                conn,
                claimed.run_id,
                claimed.attempt,
                {
                    "epoch": result["epoch"],
                    "session_id": result["session_id"],
                    "released": False,
                },
            )
        return result

    def _relay(
        self,
        run_id,
        attempt,
        spec,
        operation,
        *,
        epoch=None,
        request_id=None,
        arguments=None,
    ):
        self.require_access(spec)
        with self.service.database.connection() as conn:
            row = self._attempt(conn, run_id, attempt)
            state = json.loads(row["browser_json"]) if row["browser_json"] else {}
            environment_id = row["environment_id"]
        if state.get("released") is not False or not state.get("epoch"):
            raise DispatcherConflict("browser control has not been acquired")
        if epoch != state["epoch"]:
            raise DispatcherConflict("browser control epoch is stale")
        environment = self.runtime.handle(environment_id)
        return self._request(
            environment,
            spec.correlation.project_id,
            run_id,
            attempt,
            operation,
            epoch=epoch,
            request_id=request_id,
            arguments=arguments or {},
        )

    def invoke_worker(self, run_id, call, capability):
        client_id, spec = self.service.authorize_worker_tool(run_id, call.attempt, capability)
        if call.operation == "identity":
            policy = spec.execution.identity_sessions
            if policy is None or spec.correlation.task_kind != "execute" or not call.request_id:
                raise DispatcherStateError("identity sessions are not enabled for this Run")
            with self.service.database.connection() as conn:
                row = self._attempt(conn, run_id, call.attempt)
                environment_id = row["environment_id"]
            arguments = {**call.arguments, "policy": policy.model_dump(mode="json")}
            result = self._request(self.runtime.handle(environment_id), spec.correlation.project_id,
                                   run_id, call.attempt, "identity", request_id=call.request_id, arguments=arguments)
            self.service.authorize_worker_tool(run_id, call.attempt, capability)
            return result
        if call.operation not in {"call", "status"}:
            raise DispatcherStateError("worker cannot change browser control")
        if self.service.human_waits.active(run_id, call.attempt):
            raise DispatcherConflict("Run is waiting for human login")
        arguments = call.arguments
        if call.operation == "call":
            policy = spec.execution.identity_sessions
            selected = arguments.get("account", "A")
            if policy is not None and selected not in policy.accounts:
                raise DispatcherConflict("not_owner")
        native = arguments.get("arguments", {}) if call.operation == "call" else {}
        if "private_fill" in native:
            raise DispatcherStateError("worker cannot supply private account values")
        if "fill_account" in native:
            self.require_access(spec)
            fill = native["fill_account"]
            fill_account = arguments.get("account", "A")
            policy = spec.execution.identity_sessions
            if policy is not None and fill_account not in policy.accounts:
                raise DispatcherConflict("account_fill_unavailable")
            if (arguments.get("tool") != "browser" or set(native) != {"fill_account"}
                    or not isinstance(fill, dict) or set(fill) != {"site", "selector", "field"}
                    or fill.get("field") not in {"phone", "email", "password"}
                    or not isinstance(fill.get("selector"), str) or not 0 < len(fill["selector"]) <= 512):
                raise DispatcherStateError("invalid private account fill")
            with self.service.database.connection() as conn:
                state_row = self._attempt(conn, run_id, call.attempt)
                state = json.loads(state_row["browser_json"]) if state_row["browser_json"] else {}
            if state.get("released") is not False or call.epoch != state.get("epoch"):
                raise DispatcherConflict("browser control epoch is stale")
            callback = self.service.config.clients[client_id].callbacks[callback_ref(self.service.config, client_id)]
            try:
                response = httpx.post(callback.base_url.rstrip("/") + "/account-value",
                    json={"run_id": run_id, "attempt": call.attempt, "account": arguments.get("account", "A"),
                          "site": fill["site"], "field": fill["field"]},
                    headers={"Authorization": "Bearer " + callback.token.get_secret_value(),
                             "X-Dispatcher-Namespace": self.service.config.namespace}, timeout=15)
                if response.status_code != 200 or len(response.content) > 20000:
                    raise DispatcherConflict("account_fill_unavailable")
                value = response.json()
                if (not isinstance(value, dict) or not isinstance(value.get("value"), str) or not 0 < len(value["value"]) <= 512
                        or value.get("site") != fill["site"] or value.get("field") != fill["field"]):
                    raise DispatcherConflict("account_fill_unavailable")
            except (httpx.HTTPError, ValueError, KeyError):
                raise DispatcherConflict("account_fill_unavailable") from None
            self.service.authorize_worker_tool(run_id, call.attempt, capability)
            arguments = {**arguments, "arguments": {"private_fill": {**fill, "value": value["value"]}}}
        result = self._relay(
            run_id,
            call.attempt,
            spec,
            call.operation,
            epoch=call.epoch,
            request_id=call.request_id,
            arguments=arguments,
        )
        self.service.authorize_worker_tool(run_id, call.attempt, capability)
        return result

    def invoke_client(self, run_id, call, client_id):
        with self.service.database.transaction() as conn:
            run = run_rows.run_row(conn, run_id, self.service.config.namespace)
            if run["client_id"] != client_id:
                raise DispatcherConflict("browser Run is not owned by this client")
            row = run_rows.worker_attempt(conn, run, call.attempt, utcnow())
            spec = AgentRunSpecV1.model_validate_json(run["spec_json"])
            state = json.loads(row["browser_json"]) if row["browser_json"] else {}
        # Status discovers a receipt; all human mutations require its exact epoch.
        epoch = state.get("epoch") if call.operation == "status" else call.epoch
        if call.operation not in {"status", "takeover", "human", "handback"}:
            raise DispatcherStateError("unsupported browser operator action")
        result = self._relay(
            run_id,
            call.attempt,
            spec,
            call.operation,
            epoch=epoch,
            request_id=call.request_id,
            arguments=call.arguments,
        )
        with self.service.database.connection() as conn:
            run = run_rows.run_row(conn, run_id, self.service.config.namespace)
            run_rows.worker_attempt(conn, run, call.attempt, utcnow())
        return result

    def release(self, run_id, attempt):
        """Only the exact attempt is released; a late receipt cannot clear its successor."""
        with self.service.database.connection() as conn:
            run = run_rows.run_row(conn, run_id, self.service.config.namespace)
            row = self._attempt(conn, run_id, attempt)
            state = json.loads(row["browser_json"]) if row["browser_json"] else None
            spec = AgentRunSpecV1.model_validate_json(run["spec_json"])
        if state is None or state.get("released") is True:
            return
        environment = self.runtime.handle(row["environment_id"])
        if environment.state not in {"stopped", "destroyed"}:
            if spec.execution.identity_sessions is not None:
                receipt = self._request(environment, spec.correlation.project_id,
                                        run_id, attempt, "identity_release")
                if not isinstance(receipt, dict) or receipt.get("released") is not True:
                    raise DispatcherConflict("identity release is not confirmed")
            if spec.execution.browser_access == "project":
                receipt = self._request(
                    environment,
                    spec.correlation.project_id,
                    run_id,
                    attempt,
                    "release",
                    epoch=state.get("epoch"),
                )
                if not isinstance(receipt, dict) or receipt.get("released") is not True:
                    raise DispatcherConflict("browser release is not confirmed")
        with self.service.database.transaction() as conn:
            current = self._attempt(conn, run_id, attempt)
            if current["browser_json"] == row["browser_json"]:
                self._save(conn, run_id, attempt, {**state, "released": True})

    def recover(self):
        """Retry incomplete release after process exit, cancellation or daemon restart."""
        with self.service.database.connection() as conn:
            pending = list(
                conn.execute(
                    select(agent_run_attempts).where(
                        self.service.scope(agent_run_attempts.c.run_id),
                        agent_run_attempts.c.browser_json.is_not(None),
                    )
                ).mappings()
            )
        for row in pending:
            state = json.loads(row["browser_json"])
            if state.get("released") or (
                row["status"] in ACTIVE_ATTEMPT_STATUSES
                and row["lease_expires_at"] > utcnow()
            ):
                continue
            try:
                self.release(row["run_id"], row["attempt"])
            except Exception as exc:
                LOG.warning(
                    "browser release deferred run=%s attempt=%s error=%s",
                    row["run_id"],
                    row["attempt"],
                    type(exc).__name__,
                )
