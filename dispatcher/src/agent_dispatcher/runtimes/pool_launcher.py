"""Pool-only Linux subreaper; copied into the sandbox, stdlib only.

Not a security boundary against malicious root. Only this live reaper can attest
that all managed descendants are gone. A dead reaper never implies completion.
"""

from __future__ import annotations

import ctypes
import fcntl
import json
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path


def atomic(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + f".{os.getpid()}.tmp")
    with temporary.open("w") as stream:
        json.dump(value, stream, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read(path: Path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return None


@contextmanager
def locked(directory: Path):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (directory / "lock").open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def identity(pid: int) -> dict:
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {
        "pid": pid,
        "starttime": stat[19],
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    }


def probe() -> None:
    if sys.platform != "linux":
        raise RuntimeError("pool requires Linux subreaper")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:
        raise RuntimeError("pool requires PR_SET_CHILD_SUBREAPER")
    value = ctypes.c_int()
    if libc.prctl(37, ctypes.byref(value), 0, 0, 0) != 0 or value.value != 1:
        raise RuntimeError("pool subreaper verification failed")
    identity(os.getpid())
    Path(f"/proc/self/task/{os.getpid()}/children").read_text()


def control(directory: Path, nonce: str, environment: str) -> dict:
    with locked(directory):
        expected = {"nonce": nonce, "environment": environment}
        if read(directory / "prepared") != expected:
            return {"state": "uncertain", "reason": "launch_fence_missing"}
        state = read(directory / "identity")
        receipt = read(directory / "stopped")
        if state and any(state.get(k) != v for k, v in expected.items()):
            return {"state": "uncertain", "reason": "identity_mismatch"}
        if receipt:
            if any(receipt.get(k) != v for k, v in expected.items()):
                return {"state": "uncertain", "reason": "receipt_mismatch"}
            return receipt
        atomic(directory / "stop", expected)
        if state is None:
            # The same flock protects the first durable identity BEFORE any fork.
            # This receipt is proof of a never-launched, permanently fenced nonce;
            # a tombstone alone or a missing remote PID is never such proof.
            receipt = {**expected, "state": "stopped", "proof": "never_started"}
            atomic(directory / "stopped", receipt)
            return receipt
        try:
            alive = identity(state["pid"]) == {
                k: state[k] for k in ("pid", "starttime", "boot_id")
            }
        except (FileNotFoundError, ProcessLookupError):
            alive = False
        return {
            **state,
            "state": "stopping" if alive else "uncertain",
            "reason": "await_reaper_receipt" if alive else "reaper_lost",
        }


def launch(directory: Path, nonce: str, environment: str, command: list[str]) -> int:
    probe()  # No Agent is launched before the platform capability check.
    with locked(directory):
        if read(directory / "prepared") != {"nonce": nonce, "environment": environment}:
            return 125
        if (
            read(directory / "stop")
            or read(directory / "stopped")
            or read(directory / "identity")
        ):
            return 125  # A nonce is single-use, even following a launcher crash.
        state = {**identity(os.getpid()), "nonce": nonce, "environment": environment}
        atomic(directory / "identity", state)
        child = subprocess.Popen(command, start_new_session=True)
    returncode = None
    stopping = False
    while True:
        # Single-threaded: direct child PIDs cannot be reused until WE reap them.
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                with locked(directory):
                    atomic(
                        directory / "stopped",
                        {
                            **state,
                            "state": "stopped",
                            "proof": "reaped_all",
                            "returncode": returncode if returncode is not None else 1,
                        },
                    )
                return returncode if returncode is not None else 1
            if not pid:
                break
            if pid == child.pid:
                returncode = os.waitstatus_to_exitcode(status)
                stopping = True
        stopping = stopping or (directory / "stop").exists()
        if stopping:
            children = (
                Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()
            )
            for pid in children:
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
        time.sleep(0.05)


def prepare_session(
    path: Path, session_id: str, environment: str, options: dict
) -> dict:
    probe()
    version = subprocess.check_output(
        ["pi", "--version"],
        env={**os.environ, "PI_OFFLINE": "1", "PI_TELEMETRY": "0"},
        timeout=15,
        text=True,
    ).strip()
    # The driver relies on Pi 1.4's built-in MCP and its session protocol.
    if version != "1.4.0":
        return {"error": "pool_pi_version_unsupported"}
    home, cwd = Path(options["home"]), Path(options["cwd"])
    if (
        not path.is_absolute()
        or ".." in path.parts
        or not path.is_relative_to(home)
        or not path.resolve().is_relative_to(home.resolve())
        or path.is_symlink()
        or not cwd.is_absolute()
    ):
        return {"error": "pool_session_path_invalid"}
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with locked(path.parent / ".initialize-lock"):
        expected = {"type": "session", "version": 3, "id": session_id, "cwd": str(cwd)}
        if path.exists():
            try:
                with path.open() as stream:
                    header = json.loads(stream.readline())
            except (ValueError, OSError):
                return {"error": "pool_session_header_invalid"}
            if any(header.get(k) != v for k, v in expected.items()):
                return {"error": "pool_session_identity_mismatch"}
        else:
            if not options["allow_create"]:
                return {"error": "pool_session_file_missing"}
            cwd.mkdir(parents=True, exist_ok=True, mode=0o700)
            header = {
                **expected,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            temporary = path.with_name(
                f".session-{os.getpid()}-{time.monotonic_ns()}.tmp"
            )
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w") as stream:
                    stream.write(json.dumps(header, separators=(",", ":")) + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(
                    temporary, path
                )  # Atomic publication, NEVER replace existing data.
                directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            finally:
                temporary.unlink(missing_ok=True)
        return {"id": session_id, "path": str(path), "environment": environment}


def main() -> int:
    mode, raw_directory, nonce, environment = sys.argv[1:5]
    directory = Path(raw_directory)
    try:
        if mode == "session":
            print(
                json.dumps(
                    prepare_session(
                        directory, nonce, environment, json.loads(sys.argv[5])
                    )
                )
            )
            return 0
        if mode == "prepare":
            probe()
            with locked(directory):
                marker = {"nonce": nonce, "environment": environment}
                old = read(directory / "prepared")
                if old is not None and old != marker:
                    raise ValueError("launch fence mismatch")
                atomic(directory / "prepared", marker)
                print(json.dumps(marker))
            return 0
        if mode == "launch":
            return launch(directory, nonce, environment, json.loads(sys.argv[5]))
        if mode == "stop":
            print(
                json.dumps(
                    control(directory, nonce, environment), separators=(",", ":")
                )
            )
            return 0
        raise ValueError("unknown pool launcher mode")
    except Exception as exc:
        # Exceptions, paths, argv and environment may contain credentials.
        # Keep only structural diagnostics, never arbitrary exception content.
        errno = getattr(exc, "errno", None)
        print(
            f"pool launcher failed ({type(exc).__name__}: errno={errno}); "
            "Linux/Python subreaper and durable writable /proc-backed environment required",
            file=sys.stderr,
        )
        return 126


if __name__ == "__main__":
    sys.exit(main())
