"""Runtime and process doubles shared by executor tests."""

import json

from agent_dispatcher.runtimes import EnvironmentHandle, ProcessResult


def parse_events(driver, stdout: str, stderr: str):
    """Parse one complete worker output, as the executor's streaming parser would."""
    parser = driver.event_parser(None)
    events = parser.feed(stdout, stderr)
    parser.acknowledge(len(events))
    return events + parser.finish()


class FakeProcess:
    def __init__(self, result: ProcessResult, on_finish=None) -> None:
        self.result = result
        self.on_finish = on_finish
        self.cancel_reason = None

    def start(self) -> None:
        return None

    def wait(self, timeout) -> bool:
        return True

    def drain_output(self) -> tuple[str, str]:
        return "", ""

    def finish(self, timeout=None) -> ProcessResult:
        if self.on_finish is not None:
            self.on_finish()
        if self.cancel_reason:
            return ProcessResult(
                returncode=137,
                stdout="",
                stderr="",
                cancelled=True,
                cancel_reason=self.cancel_reason,
            )
        return self.result

    def cancel(self, reason: str) -> None:
        self.cancel_reason = reason


class StreamingProcess:
    def __init__(self, chunk: str, before_finish) -> None:
        self.chunk = chunk
        self.before_finish = before_finish
        self.step = 0

    def start(self) -> None:
        return None

    def wait(self, timeout) -> bool:
        del timeout
        self.step += 1
        if self.step == 1:
            return False
        self.before_finish()
        return True

    def drain_output(self) -> tuple[str, str]:
        chunk, self.chunk = self.chunk, ""
        return chunk, ""

    def finish(self, timeout=None) -> ProcessResult:
        del timeout
        return ProcessResult(0, "", "")

    def cancel(self, reason: str) -> None:
        del reason


class FakeRuntime:
    def __init__(self, *, record_result: bool = True, returncode: int = 0) -> None:
        self.record_result = record_result
        self.returncode = returncode
        self.files: dict[str, str] = {}
        self.process_count = 0
        self.process_envs: list[dict[str, str]] = []
        self.commands: list[list[str]] = []
        self.process_cwds: list[str] = []
        self.session_id = None

    def handle(self, environment_id):
        return EnvironmentHandle(
            id=environment_id, external_id="sandbox-1", state="active", links={}
        )

    def close(self) -> None:
        return None

    def ensure(self, client_id, spec) -> EnvironmentHandle:
        return EnvironmentHandle(
            id="env-1", external_id="sandbox-1", state="active", links={}
        )

    def write_text(self, environment, path, content) -> None:
        self.files[path] = content

    def read_text(self, environment, path):
        return self.files.get(path)

    def start_process(
        self,
        environment,
        *,
        command,
        env,
        cwd,
        timeout_seconds,
        idle_timeout_seconds,
    ) -> FakeProcess:
        from agent_dispatcher.runtimes.pool_process import LAUNCHER

        if len(command) > 2 and command[1] == LAUNCHER:
            mode = command[2]
            if mode == "session":
                self.session_id = command[4]
                self.files[command[3]] = (
                    json.dumps({"type": "session", "id": self.session_id}) + "\n"
                )
                return FakeProcess(
                    ProcessResult(
                        0,
                        json.dumps(
                            {
                                "id": self.session_id,
                                "path": command[3],
                                "environment": environment.external_id,
                            }
                        ),
                        "",
                    )
                )
            if mode == "prepare":
                return FakeProcess(
                    ProcessResult(
                        0,
                        json.dumps({"nonce": command[4], "environment": command[5]}),
                        "",
                    )
                )
            if mode == "stop":
                return FakeProcess(
                    ProcessResult(
                        0,
                        json.dumps(
                            {
                                "state": "stopped",
                                "nonce": command[4],
                                "environment": command[5],
                                "proof": "reaped_all",
                                "pid": 123,
                                "starttime": "100",
                                "boot_id": "fake-boot",
                                "returncode": 0,
                            }
                        ),
                        "",
                    )
                )
            assert mode == "launch"
            self.files[command[3] + "/stopped"] = json.dumps(
                {
                    "state": "stopped",
                    "nonce": command[4],
                    "environment": command[5],
                    "proof": "reaped_all",
                    "pid": 123,
                    "starttime": "100",
                    "boot_id": "fake-boot",
                    "returncode": self.returncode
                    if "AGENT_DISPATCHER_RESULT_PATH" in env
                    else 0,
                }
            )
            command = json.loads(command[-1])
        self.process_count += 1
        self.process_envs.append(dict(env))
        self.commands.append(list(command))
        self.process_cwds.append(cwd)
        if "AGENT_DISPATCHER_RESULT_PATH" not in env:
            return FakeProcess(ProcessResult(0, "", ""))

        def record_result() -> None:
            if not self.record_result:
                return
            result_path = env["AGENT_DISPATCHER_RESULT_PATH"]
            self.files[result_path] = json.dumps(
                {
                    "tool_name": "submit_result",
                    "arguments": {
                        "fact": "PoC crashes the vulnerable build",
                        "poc_id": "poc-1",
                    },
                }
            )

        return FakeProcess(
            ProcessResult(
                self.returncode,
                json.dumps({"type": "session", "id": self.session_id})
                + "\n"
                + json.dumps(
                    {
                        "type": "message_end",
                        "message": {
                            "role": "assistant",
                            "content": [{"type": "text", "text": "done"}],
                            "usage": {
                                "input": 100,
                                "output": 20,
                                "cacheRead": 400,
                                "cacheWrite": 0,
                            },
                        },
                    }
                ),
                "",
            ),
            on_finish=record_result,
        )

    def stop(self, environment) -> None:
        return None

    def destroy(self, environment) -> None:
        return None


