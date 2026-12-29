from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from dispatcher_contracts import RunEvent, RunUsage

MAX_EVENT_CONTENT = 32_000

# Capture only this known warning and its optional, immediately following hint.
# re.split retains the capture so other stderr (including errors) stays intact.
_ENV_PROXY_WARNING = re.compile(
    r"(^\(node:\d+\) \[UNDICI-EHPA\] Warning: EnvHttpProxyAgent is experimental, "
    r"expect them to change at any time\."
    r"(?:\r?\n\(Use `node(?::\d+)? --trace-warnings \.\.\.` "
    r"to show where the warning was created\))?\r?$)",
    re.MULTILINE,
)


@dataclass(frozen=True, slots=True)
class RawEvent:
    kind: str
    content: str
    tool_name: str | None = None
    is_error: bool = False
    recorded_at: datetime | None = None
    agent_id: str | None = None
    parent_id: str | None = None
    call_id: str | None = None
    turn_index: int | None = None
    usage: RunUsage | None = None


def event_content(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()[:MAX_EVENT_CONTENT]
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))[
        :MAX_EVENT_CONTENT
    ]


def raw_event(
    kind: str,
    content: Any,
    *,
    tool_name: str | None = None,
    is_error: bool = False,
    recorded_at: datetime | None = None,
    agent_id: str | None = None,
    parent_id: str | None = None,
    call_id: str | None = None,
    usage: RunUsage | None = None,
) -> RawEvent | None:
    text = event_content(content)
    if not text:
        return None
    return RawEvent(
        kind=kind,
        content=text,
        tool_name=tool_name,
        is_error=is_error,
        recorded_at=recorded_at,
        agent_id=agent_id,
        parent_id=parent_id,
        call_id=call_id,
        usage=usage,
    )


def parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def token_count(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def mapped_usage(
    value: Any,
    fields: tuple[tuple[str, str], ...],
    *,
    inclusive_input: bool = False,
) -> RunUsage | None:
    if not isinstance(value, dict):
        return None
    counters: dict[str, int] = {}
    for source, target in fields:
        count = token_count(value.get(source))
        if count is not None:
            counters[target] = count
    if not any(counters.values()):
        return None
    if inclusive_input and "input_tokens" in counters:
        counters["input_tokens"] = max(
            counters["input_tokens"]
            - counters.get("cache_read_tokens", 0)
            - counters.get("cache_write_tokens", 0),
            0,
        )
    return RunUsage(**counters)


def build_events(raw: list[RawEvent], stderr: str) -> list[RunEvent]:
    values = list(raw)
    for index, part in enumerate(_ENV_PROXY_WARNING.split(stderr)):
        content = part.strip()
        if content:
            warning = index % 2 == 1
            values.append(RawEvent(
                "warning" if warning else "error",
                content[-MAX_EVENT_CONTENT:],
                is_error=not warning,
            ))
    now = datetime.now(timezone.utc)
    return [
        RunEvent(
            seq=seq,
            kind=item.kind,
            content=item.content,
            tool_name=item.tool_name,
            agent_id=item.agent_id,
            parent_id=item.parent_id,
            call_id=item.call_id,
            turn_index=item.turn_index,
            usage=item.usage,
            is_error=item.is_error,
            recorded_at=item.recorded_at or now,
        )
        for seq, item in enumerate(values[:2000])
        if item.content
    ]
