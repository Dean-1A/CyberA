from __future__ import annotations

import json
import time
import uuid
from importlib import resources

from agent_dispatcher.runtimes.base import ProcessResult, WorkerProcessError

LAUNCHER = "/opt/agent-dispatcher/pool-launcher-v1.py"
ROOT = "/tmp/agent-dispatcher-pool"


class PoolSessionError(RuntimeError):
    pass


def stop_receipt_matches(ref: dict, value: dict | None) -> bool:
    """Validate a durable process-tree receipt without contacting its container."""
    if (
        not isinstance(value, dict)
        or not ref.get("nonce")
        or not ref.get("external_id")
    ):
        return False
    if (
        value.get("state") != "stopped"
        or value.get("nonce") != ref["nonce"]
        or value.get("environment") != ref["external_id"]
    ):
        return False
    identity = ref.get("identity")
    if value.get("proof") == "never_started":
        return not identity
    fields = ("pid", "starttime", "boot_id")
    return (
        value.get("proof") == "reaped_all"
        and all(value.get(k) for k in fields)
        and (not identity or all(identity.get(k) == value[k] for k in fields))
    )


class PoolProcessController:
    """Common durable protocol over the Docker process transport."""

    def __init__(self, runtime):
        self.runtime = runtime

    def command(self, ref: dict, mode: str) -> list[str]:
        return [
            "python3",
            LAUNCHER,
            mode,
            ref["directory"],
            ref["nonce"],
            ref["external_id"],
        ]

    def call(self, environment, ref: dict, mode: str) -> dict:
        process = self.runtime.start_process(
            environment,
            command=self.command(ref, mode),
            env={},
            cwd="/",
            timeout_seconds=10,
            idle_timeout_seconds=None,
        )
        process.start()
        result = process.finish(timeout=15)
        if result.returncode != 0:
            raise RuntimeError(
                "pool control unavailable: requires Linux/Python subreaper"
                f": rc={result.returncode}"
            )
        return json.loads(result.stdout)

    def prepare_session(self, environment, ref: dict) -> None:
        self.runtime.write_text(
            environment,
            LAUNCHER,
            resources.files("agent_dispatcher.runtimes")
            .joinpath("pool_launcher.py")
            .read_text(),
        )
        options = dict(
            home=ref["home"], cwd=ref["cwd"], allow_create=not ref["initialized"]
        )
        process = self.runtime.start_process(
            environment,
            command=[
                "python3",
                LAUNCHER,
                "session",
                ref["path"],
                ref["id"],
                environment.external_id,
                json.dumps(options),
            ],
            env={},
            cwd="/",
            timeout_seconds=20,
            idle_timeout_seconds=None,
        )
        process.start()
        result = process.finish(timeout=25)
        try:
            value = json.loads(result.stdout) if result.returncode == 0 else {}
        except ValueError:
            value = {}
        if value != {
            "id": ref["id"],
            "path": ref["path"],
            "environment": environment.external_id,
        }:
            error = value.get("error") if isinstance(value, dict) else None
            allowed = {
                "pool_pi_version_unsupported",
                "pool_session_path_invalid",
                "pool_session_header_invalid",
                "pool_session_identity_mismatch",
                "pool_session_file_missing",
            }
            if isinstance(error, str) and error in allowed:
                raise PoolSessionError(error)
            # stdout/stderr/JSON values can contain worker credentials. Report
            # only structural diagnostics, not arbitrary subprocess output.
            detail = {
                "rc": result.returncode,
                "stdout_present": bool(result.stdout),
                "stderr_present": bool(result.stderr),
                "response_type": type(value).__name__,
            }
            raise PoolSessionError(
                f"pool_session_preflight_unavailable: {json.dumps(detail)}"
            )

    def prepare(self, environment) -> dict:
        self.runtime.write_text(
            environment,
            LAUNCHER,
            resources.files("agent_dispatcher.runtimes")
            .joinpath("pool_launcher.py")
            .read_text(),
        )
        nonce = uuid.uuid4().hex
        ref = {
            "nonce": nonce,
            "directory": f"{ROOT}/{nonce}",
            "external_id": environment.external_id,
            "environment_id": environment.id,
        }
        identity = getattr(self.runtime, "process_backend_identity", None)
        if identity is not None:
            backend = identity(environment)
            if isinstance(backend, dict):
                ref["backend_identity"] = backend
        marker = self.call(environment, ref, "prepare")
        if marker != {"nonce": nonce, "environment": environment.external_id}:
            raise RuntimeError("pool launch fence was not prepared")
        return ref

    def wait_for_exit(self, environment, ref: dict, timeout: float = 5) -> dict | None:
        """Observe a reaper receipt without requesting that it stop the Agent."""
        if (
            environment.id != ref["environment_id"]
            or environment.external_id != ref["external_id"]
        ):
            return None
        deadline = time.monotonic() + timeout
        read_errors = 0
        while True:
            try:
                raw = self.runtime.read_text(environment, ref["directory"] + "/stopped")
                value = json.loads(raw) if raw else None
                read_errors = 0
            except Exception:
                # Retry observation, never manufacture an exit proof or stop a
                # process just because its transport had a transient read error.
                read_errors += 1
                if read_errors >= 3:
                    return None
                value = None
            if stop_receipt_matches(ref, value):
                return value
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.1)

    def confirm_stop(self, environment, ref: dict, timeout: float = 5) -> dict | None:
        if (
            environment.id != ref["environment_id"]
            or environment.external_id != ref["external_id"]
        ):
            return None
        deadline = time.monotonic() + timeout
        while True:
            try:
                value = self.call(environment, ref, "stop")
            except Exception:
                return None
            if stop_receipt_matches(ref, value):
                return value
            if (
                value.get("state") in {"uncertain", "stopped"}
                or time.monotonic() >= deadline
            ):
                return None
            time.sleep(0.1)


class PoolProcess:
    def __init__(
        self,
        controller,
        environment,
        ref,
        *,
        command,
        env,
        cwd,
        timeout_seconds,
        idle_timeout_seconds,
    ):
        self.controller = controller
        self.environment = environment
        self.ref = ref
        self.native = controller.runtime.start_process(
            environment,
            command=[*controller.command(ref, "launch"), json.dumps(command)],
            env=env,
            cwd=cwd,
            timeout_seconds=None,
            idle_timeout_seconds=None,
        )
        self.timeout_seconds = timeout_seconds
        self.idle_timeout_seconds = idle_timeout_seconds
        self.started_at = self.last_output_at = time.monotonic()
        self.cancel_reason = None
        self.timed_out = False
        self.receipt = None

    def start(self):
        self.started_at = self.last_output_at = time.monotonic()
        self.native.start()

    def wait(self, timeout):
        done = self.native.wait(timeout)
        now = time.monotonic()
        if not done and (
            (self.timeout_seconds and now - self.started_at >= self.timeout_seconds)
            or (
                self.idle_timeout_seconds
                and now - self.last_output_at >= self.idle_timeout_seconds
            )
        ):
            self.timed_out = True
            self.cancel("pool process timeout")
            return True
        return done

    def drain_output(self):
        output = self.native.drain_output()
        if any(output):
            self.last_output_at = time.monotonic()
        return output

    def cancel(self, reason):
        self.cancel_reason = self.cancel_reason or reason
        self.receipt = self.controller.confirm_stop(self.environment, self.ref)

    def finish(self, timeout=None):
        if self.native.wait(5):
            transport = self.native.finish(timeout=1)
            stdout, stderr = transport.stdout, transport.stderr
        else:
            stdout, stderr = self.drain_output()
        self.receipt = self.receipt or self.controller.wait_for_exit(
            self.environment, self.ref
        )
        if not self.receipt:
            # Explicit failure cleanup may stop the process later; finishing is
            # read-only and must never manufacture a successful exit proof.
            raise WorkerProcessError(
                "worker_transport_error",
                "Execution transport ended without a confirmed process exit"
                + (f": {stderr[-4000:]}" if stderr else ""),
            )
        return ProcessResult(
            returncode=self.receipt.get("returncode", 125),
            stdout=stdout,
            stderr=stderr,
            cancelled=bool(self.cancel_reason),
            timed_out=self.timed_out,
            cancel_reason=self.cancel_reason,
        )

    def durable_ref(self):
        ref = dict(self.ref)
        for name in ("exec_id", "bash_id"):
            value = getattr(self.native, name, None)
            if value:
                ref[name] = value
        try:
            raw = self.controller.runtime.read_text(
                self.environment, self.ref["directory"] + "/identity"
            )
            identity = json.loads(raw) if raw else None
            if (
                identity
                and identity.get("nonce") == ref["nonce"]
                and identity.get("environment") == ref["external_id"]
            ):
                if "identity" not in ref:
                    ref["identity"] = identity
        except Exception:
            pass  # Lack of a receipt remains uncertain; identity lookup is not proof.
        if self.receipt:
            ref["receipt"] = self.receipt
        self.ref = ref
        return ref
