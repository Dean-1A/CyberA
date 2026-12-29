from __future__ import annotations

import json
import logging
import re
from dataclasses import replace
from importlib import resources

from dispatcher_contracts import BudgetUsage

from agent_dispatcher.agents.base import (
    AgentDriver,
    PreparedWorker,
    json_lines,
    shell_with_prompt,
)
from agent_dispatcher.agents.pi.mcp import (
    RESULT_SERVER,
    pi_mcp_config_json,
    result_tool_names,
)
from agent_dispatcher.config import WorkerProfileConfig
from agent_dispatcher.llm.faults import classify_model_fault
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runs.timeline import RawEvent, mapped_usage, raw_event

PI_PROVIDER_PATH = "/opt/agent-dispatcher/pi_provider.ts"
MODEL_LOG = logging.getLogger("agent_dispatcher.model_requests")
# An allowlist naming an mcp__ tool also filters MCP tools, whenever and by
# whichever extension they are registered; unset leaves the default selection.
TOOL_ALLOWLIST_ARG = '${AGENT_DISPATCHER_PI_TOOLS:+--tools "$AGENT_DISPATCHER_PI_TOOLS"}'


class PiDriver(AgentDriver):
    type_name = "pi"

    def agents_md_path(self, prepared: PreparedWorker) -> str | None:
        # The final directory after session HOME remapping.
        return f"{prepared.env['PI_CODING_AGENT_DIR']}/AGENTS.md"

    def healthcheck(self, profile: WorkerProfileConfig) -> list[str]:
        # 凭据只在 attempt 环境，不进入命令 argv。
        code = (
            resources.files("agent_dispatcher.agents.pi")
            .joinpath("healthcheck.py")
            .read_text(encoding="utf-8")
        )
        return ["python3", "-c", code]

    def prepare_execute(
        self,
        profile: WorkerProfileConfig,
        paths: RunPaths,
        *,
        run_id: str,
        session_id: str | None,
        session_file: str | None = None,
    ) -> PreparedWorker:
        del run_id
        env = profile.env
        session_reference = session_file or session_id
        session_args = ["--session", session_reference] if session_reference else []
        seeded = bool(env.get("PI_AGENT_DIR_SEED"))
        # Always the session's own directory: Run files written there (AGENTS.md,
        # skills) must not be shared by Runs in one environment.
        agent_dir = f"{paths.home}/.pi/agent"
        argv = [
            "pi",
            "--mode",
            "json",
            *session_args,
            # The work directory is model-writable and reused on resume, so
            # project-local .pi resources there must never load as code.
            "--no-approve",
            "-e",
            PI_PROVIDER_PATH,
            "--provider",
            "agent-dispatcher",
            "--model",
            env["PI_MODEL"],
            "--thinking",
            env.get("PI_THINKING", "high"),
        ]
        command = shell_with_prompt(
            argv, paths.prompt, stdin=True, shell_args=TOOL_ALLOWLIST_ARG
        )
        if seeded:
            # Copy the image's seeded extensions without replacing the files the
            # executor already wrote; env names follow the session HOME remap.
            # Some cp versions exit non-zero when -n skips a file.
            command[-1] = (
                'mkdir -p "$PI_CODING_AGENT_DIR" && '
                '{ cp -Rn "$PI_AGENT_DIR_SEED/." "$PI_CODING_AGENT_DIR/" '
                '|| [ -d "$PI_CODING_AGENT_DIR" ]; } && ' + command[-1]
            )
        return PreparedWorker(
            command=command,
            env={
                **env,
                "HOME": paths.home,
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGENT_DISPATCHER_MCP_CONFIG": paths.mcp,
            },
            session_id=session_id,
        )

    def run_env(self, spec, env: dict[str, str]) -> dict[str, str]:
        results = result_tool_names(RESULT_SERVER, [tool.name for tool in spec.result_tools])
        values = {"AGENT_DISPATCHER_PI_RESULT_TOOLS": json.dumps(results)}
        # Decide and settlement Runs see only their declared tools.
        graph_only = env.get("AGENT_DISPATCHER_GRAPH_ONLY") == "1"
        report = spec.correlation.task_kind == "report"
        restricted = graph_only or env.get("AGENT_DISPATCHER_SETTLEMENT") == "1" or report
        values["AGENT_DISPATCHER_DAST_CLI_CAPABILITIES"] = (
            "1"
            if spec.correlation.scenario == "dast"
            and spec.correlation.task_kind == "execute"
            and not restricted
            else "0"
        )
        if restricted:
            if not results:
                raise ValueError("a restricted Pi Run must declare result tools")
            tools = [
                *results,
                *(tool.name for tool in spec.live_tools),
                *(["read", "grep", "find", "ls"] if report else [] if graph_only else ["read"]),
            ]
            if report and spec.correlation.labels.get("report_reproduction") == "allowed":
                tools.extend(["bash", "write", "edit"])
            values["AGENT_DISPATCHER_PI_TOOLS"] = ",".join(tools)
        elif getattr(spec, "resume_session_from", None):
            # Pi restores the transcript's last tool loadout when --tools is unset;
            # re-enable default built-in tools after resuming from a restricted settlement run.
            values["AGENT_DISPATCHER_PI_TOOLS"] = "+read,+bash,+edit,+write"
        return values

    def extract_session(
        self, prepared: str | None, stdout: str, stderr: str
    ) -> str | None:
        del stderr
        for event in json_lines(stdout):
            if event.get("type") == "session" and isinstance(event.get("id"), str):
                return event["id"]
        return prepared

    def new_event_state(self) -> dict:
        return {"tools": {}, "turns_completed": 0, "turn_index": None}

    def parse_event(self, event: dict, state) -> list[RawEvent]:
        kind = event.get("type")
        if kind == "turn_start":
            state["turn_index"] = state["turns_completed"] + 1
            return []
        if kind == "turn_end":
            if (event.get("message") or {}).get("stopReason") not in {
                "error",
                "aborted",
            }:
                state["turns_completed"] += 1
            return []
        if kind == "dispatcher_budget":
            try:
                usage = BudgetUsage.model_validate(event.get("usage"))
            except ValueError:
                return []
            parsed = raw_event(
                "phase",
                {
                    "phase": "agent_budget",
                    "state": event.get("state"),
                    **usage.model_dump(mode="json"),
                },
                agent_id="pi:root",
            )
            return [parsed] if parsed else []
        if kind == "dispatcher_human_wait":
            request_id = event.get("request_id")
            attempt = event.get("attempt")
            if (
                event.get("state") not in {"waiting", "resumed", "stopped"}
                or not isinstance(request_id, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/~-]{0,255}", request_id)
                or type(attempt) is not int
                or attempt < 1
            ):
                return []
            parsed = raw_event(
                "phase",
                {
                    "phase": "human_login",
                    "state": event["state"],
                    "request_id": request_id,
                    "attempt": attempt,
                },
                agent_id="pi:root",
            )
            return [parsed] if parsed else []
        if kind == "dispatcher_control":
            parsed = raw_event(
                "phase",
                {
                    "phase": "agent_control",
                    "state": event.get("state"),
                    "kind": event.get("kind"),
                    **{
                        key: event[key]
                        for key in ("control_id", "message", "prompt")
                        if isinstance(event.get(key), str)
                    },
                },
                agent_id="pi:root",
            )
            return [parsed] if parsed else []
        return [
            replace(item, turn_index=state["turn_index"])
            if item.kind in {"think", "tool_use", "tool_result"}
            else item
            for item in self._parse_event(event, state)
        ]

    def _parse_event(self, event: dict, state) -> list[RawEvent]:
        events: list[RawEvent] = []
        tools = state["tools"]
        event_type = event.get("type")
        if event_type == "dispatcher_model_response":
            stage = event.get("stage")
            previous = state.get("model_response") or {}
            snapshot = {**previous, **event}
            if stage == "started" or stage is None:
                state["model_response"] = snapshot = dict(event)
            elif (
                event.get("request_id")
                and previous.get("request_id")
                and event["request_id"] != previous["request_id"]
            ):
                # Cancellation from an older stream may arrive after a retry starts.
                snapshot = dict(event)
            elif previous.get("stage") in {"body_error", "transport_error", "error"} and stage in {"body_cancel", "body_abort", "complete"}:
                # Preserve the primary failure and its time/cause for message_end.
                pass
            else:
                state["model_response"] = snapshot
            if stage in {"complete", "transport_error", "error", "body_error", "body_abort", "body_cancel"}:
                MODEL_LOG.info("model_request %s", json.dumps({
                    **{key: value for key, value in snapshot.items() if key not in {"type", "stage"}},
                    "state": stage, "turn_index": state["turn_index"],
                }, ensure_ascii=False))
            return []  # Transport diagnostics belong in operational logs, not the work timeline.
        if event_type in {"auto_retry_start", "auto_retry_end"}:
            payload = {key: value for key, value in event.items() if key != "type"}
            payload["phase"] = "pi_auto_retry"
            payload["state"] = (
                "started" if event_type == "auto_retry_start" else "ended"
            )
            parsed = raw_event("phase", payload, agent_id="pi:root")
            return [parsed] if parsed is not None else []
        if event_type in {"compaction_start", "compaction_end"}:
            payload = {key: value for key, value in event.items() if key != "type"}
            payload["phase"] = "compaction"
            payload["state"] = (
                "started" if event_type == "compaction_start" else "ended"
            )
            parsed = raw_event("phase", payload, agent_id="pi:root")
            return [parsed] if parsed is not None else []
        if event_type == "tool_execution_start":
            call_id = event.get("toolCallId")
            name = event.get("toolName")
            if not isinstance(name, str):
                name = "Tool"
            if isinstance(call_id, str):
                tools[call_id] = name
            parsed = raw_event(
                "tool_use",
                event.get("args") or {},
                tool_name=name,
                agent_id="pi:root",
                call_id=call_id if isinstance(call_id, str) else None,
            )
            return [parsed] if parsed is not None else []
        if event_type == "tool_execution_end":
            call_id = event.get("toolCallId")
            fallback = event.get("toolName")
            name = tools.pop(
                call_id,
                fallback if isinstance(fallback, str) else "Tool",
            )
            result = event.get("result") or {}
            if isinstance(result, dict):
                # Built-in MCP adds the full, untruncated CallToolResult for
                # scripts. The timeline keeps what the model saw and
                # details.fullOutputPath, so a bounded record stays valid JSON.
                result = {k: v for k, v in result.items() if k != "structuredContent"}
            parsed = raw_event(
                "tool_result",
                result,
                tool_name=name,
                is_error=event.get("isError") is True,
                agent_id="pi:root",
                call_id=call_id if isinstance(call_id, str) else None,
            )
            return [parsed] if parsed is not None else []
        if event_type != "message_end":
            return []
        message = event.get("message")
        if not isinstance(message, dict) or message.get("role") != "assistant":
            return []
        usage = mapped_usage(
            message.get("usage"),
            (
                ("input", "input_tokens"),
                ("output", "output_tokens"),
                ("cacheRead", "cache_read_tokens"),
                ("cacheWrite", "cache_write_tokens"),
            ),
        )
        blocks = message.get("content")
        if isinstance(blocks, list):
            for block in blocks:
                if not isinstance(block, dict) or block.get("type") not in {
                    "text",
                    "thinking",
                }:
                    continue
                parsed = raw_event(
                    "think",
                    block.get("text") or block.get("thinking") or "",
                    agent_id="pi:root",
                    usage=usage,
                )
                if parsed is not None:
                    events.append(parsed)
                    usage = None
        if usage is not None:
            parsed = raw_event(
                "phase",
                {"phase": "usage"},
                agent_id="pi:root",
                usage=usage,
            )
            if parsed is not None:
                events.append(parsed)
        state["model_fault"] = None
        if message.get("stopReason") == "error":
            response = state.get("model_response") or {}
            raw = dict(response)
            if (response.get("http_status") or 0) < 400 or not response.get("message"):
                raw["message"] = message.get("errorMessage") or "Pi model request failed"
            # Worker transport already sanitizes HTTP errors. The timeline's
            # credential redactor also runs before this driver is called.
            fault = classify_model_fault(
                raw, source="model_request", redact=lambda s: s
            )
            state["model_fault"] = fault
            MODEL_LOG.warning("model_request %s", json.dumps({
                **{key: value for key, value in response.items() if key not in {"type", "stage"}},
                "state": "model_error", "stop_reason": "error", "turn_index": state["turn_index"],
                "fault": fault.model_dump(mode="json"),
            }, ensure_ascii=False))
            parsed = raw_event(
                "error",
                fault.model_dump_json(),
                agent_id="pi:root",
                is_error=True,
            )
            if parsed is not None:
                events.append(parsed)
        return events

    def runtime_files(
        self,
        paths: RunPaths,
        *,
        run_id: str,
    ) -> dict[str, str]:
        package = resources.files("agent_dispatcher.agents.pi")
        return {
            PI_PROVIDER_PATH: package.joinpath("provider.ts").read_text(
                encoding="utf-8"
            ),
            "/opt/agent-dispatcher/model-errors.ts": package.joinpath(
                "model-errors.ts"
            ).read_text(encoding="utf-8"),
            "/opt/agent-dispatcher/model-transport.ts": package.joinpath(
                "model-transport.ts"
            ).read_text(encoding="utf-8"),
            "/opt/agent-dispatcher/budget.ts": package.joinpath("budget.ts").read_text(
                encoding="utf-8"
            ),
            "/opt/agent-dispatcher/live-tools.ts": package.joinpath(
                "live-tools.ts"
            ).read_text(encoding="utf-8"),
            "/opt/agent-dispatcher/control.ts": package.joinpath(
                "control.ts"
            ).read_text(encoding="utf-8"),
            "/opt/agent-dispatcher/runtime-capabilities.ts": package.joinpath(
                "runtime-capabilities.ts"
            ).read_text(encoding="utf-8"),
            "/opt/agent-dispatcher/untrusted-boundary.ts": package.joinpath(
                "untrusted-boundary.ts"
            ).read_text(encoding="utf-8"),
            paths.mcp: pi_mcp_config_json(run_id, paths),
        }
