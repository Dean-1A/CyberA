from __future__ import annotations

import json
import re

from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.sandbox_tools.result.config import mcp_config

# Pi's built-in MCP names tools `mcp__<server>__<tool>`, sanitized, and hashes
# names over 64 characters or colliding after sanitizing. Result tools must keep
# a predictable name, so those cases are rejected instead of hashed.
MAX_TOOL_NAME = 64
RESULT_SERVER = "agent_dispatcher"


def pi_tool_name(server: str, tool: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", f"mcp__{server}__{tool}")


def result_tool_names(server: str, tools: list[str]) -> list[str]:
    names = [pi_tool_name(server, tool) for tool in tools]
    for tool, name in zip(tools, names, strict=True):
        if len(name) > MAX_TOOL_NAME:
            raise ValueError(f"result tool name is too long for Pi: {tool}")
        if names.count(name) > 1:
            raise ValueError(f"result tool names collide in Pi: {name}")
    return names


def pi_mcp_config_json(run_id: str, paths: RunPaths) -> str:
    return render_pi_mcp(mcp_config(run_id, paths))


def render_pi_mcp(config: dict) -> str:
    # The provider extension registers these servers for the session. Direct
    # exposure declares their tools to the model instead of codemode scripts.
    return json.dumps(
        {
            "mcpServers": {
                name: {**server, "exposure": "direct"}
                for name, server in config["mcpServers"].items()
            }
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
