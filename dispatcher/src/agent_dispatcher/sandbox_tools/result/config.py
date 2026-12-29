from __future__ import annotations

import json

from agent_dispatcher.runs.paths import RunPaths

RESULT_SERVER_PATH = "/opt/agent-dispatcher/result_tool.py"


def result_env(run_id: str, paths: RunPaths) -> dict[str, str]:
    return {
        "AGENT_DISPATCHER_RUN_ID": run_id,
        "AGENT_DISPATCHER_RESULT_TOOLS_PATH": paths.tools,
        "AGENT_DISPATCHER_RESULT_PATH": paths.result,
        "AGENT_DISPATCHER_WORK_DIR": paths.work,
    }


def mcp_config(run_id: str, paths: RunPaths) -> dict:
    return {
        "mcpServers": {
            "agent_dispatcher": {
                "command": "python3",
                "args": [RESULT_SERVER_PATH],
                "env": result_env(run_id, paths),
            }
        }
    }


def mcp_config_json(run_id: str, paths: RunPaths) -> str:
    return json.dumps(
        mcp_config(run_id, paths),
        ensure_ascii=False,
        separators=(",", ":"),
    )


def result_tool_definitions(spec) -> str:
    return json.dumps(
        [
            {
                "name": item.name,
                "description": item.description,
                "inputSchema": item.input_schema,
            }
            for item in spec.result_tools
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
