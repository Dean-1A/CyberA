"""Human-friendly Unicode tables, key-value cards, JSON, and YAML rendering."""

from __future__ import annotations

import json
import sys
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, TextIO

import yaml

OutputMode = Literal["human", "json", "yaml"]


def display_width(text: str) -> int:
    width = 0
    for ch in text:
        if unicodedata.combining(ch):
            continue
        width += 2 if unicodedata.east_asian_width(ch) in {"W", "F"} else 1
    return width


def truncate(text: Any, max_width: int = 64) -> str:
    raw = "" if text is None else str(text).replace("\r", " ").replace("\n", " ").strip()
    if max_width <= 1 or display_width(raw) <= max_width:
        return raw
    out: list[str] = []
    used = 0
    limit = max_width - 1
    for ch in raw:
        w = 0 if unicodedata.combining(ch) else (
            2 if unicodedata.east_asian_width(ch) in {"W", "F"} else 1
        )
        if used + w > limit:
            break
        out.append(ch)
        used += w
    return "".join(out) + "…"


def pad_right(text: str, target_width: int) -> str:
    gap = max(0, target_width - display_width(text))
    return text + (" " * gap)


def format_table(
    headers: Sequence[str],
    rows: Iterable[Sequence[Any]],
    *,
    max_col_width: int = 72,
    empty_message: str = "(none)",
) -> str:
    rendered_rows = [
        [truncate(cell, max_col_width) for cell in row] for row in rows
    ]
    if not rendered_rows:
        return empty_message
    hdrs = [str(h) for h in headers]
    widths = [display_width(h) for h in hdrs]
    for row in rendered_rows:
        for idx, cell in enumerate(row):
            if idx < len(widths):
                widths[idx] = max(widths[idx], display_width(cell))

    header_line = "  ".join(pad_right(h, widths[i]) for i, h in enumerate(hdrs))
    rule_line = "  ".join("─" * widths[i] for i in range(len(hdrs)))
    body_lines = [
        "  ".join(
            pad_right(row[i] if i < len(row) else "", widths[i])
            for i in range(len(hdrs))
        )
        for row in rendered_rows
    ]
    return "\n".join([header_line, rule_line, *body_lines])


def format_kv(items: Sequence[tuple[str, Any]]) -> str:
    if not items:
        return "(empty)"
    key_width = max(display_width(str(k)) for k, _ in items)
    lines = []
    for k, v in items:
        val = "-" if v is None or v == "" else str(v)
        lines.append(f"{pad_right(str(k), key_width)} : {val}")
    return "\n".join(lines)


class OutputRenderer:
    def __init__(
        self,
        mode: OutputMode = "human",
        *,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        self.mode = mode
        self.stdout = stdout or sys.stdout
        self.stderr = stderr or sys.stderr

    def print_line(self, text: str = "") -> None:
        self.stdout.write(f"{text}\n")
        self.stdout.flush()

    def warn(self, text: str) -> None:
        self.stderr.write(f"{text}\n")
        self.stderr.flush()

    def emit(
        self,
        data: Any,
        *,
        title: str | None = None,
        headers: Sequence[str] | None = None,
        rows: Iterable[Sequence[Any]] | None = None,
        kv: Sequence[tuple[str, Any]] | None = None,
        empty_message: str = "(none)",
        max_col_width: int = 72,
    ) -> None:
        if self.mode == "json":
            self.stdout.write(
                json.dumps(data, ensure_ascii=False, indent=2, default=str) + "\n"
            )
            self.stdout.flush()
            return
        if self.mode == "yaml":
            self.stdout.write(
                yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
            )
            self.stdout.flush()
            return

        parts: list[str] = []
        if title:
            parts.append(title)
        if kv is not None:
            parts.append(format_kv(kv))
        if headers is not None and rows is not None:
            parts.append(
                format_table(
                    headers,
                    rows,
                    max_col_width=max_col_width,
                    empty_message=empty_message,
                )
            )
        if not parts:
            if data is None:
                parts.append("ok")
            elif isinstance(data, Mapping):
                parts.append(
                    format_kv(
                        [
                            (
                                str(k),
                                json.dumps(v, ensure_ascii=False, default=str)
                                if isinstance(v, (dict, list))
                                else v,
                            )
                            for k, v in data.items()
                        ]
                    )
                )
            elif isinstance(data, list):
                if not data:
                    parts.append(empty_message)
                elif all(isinstance(item, Mapping) for item in data):
                    keys = list(data[0].keys())
                    parts.append(
                        format_table(
                            keys,
                            [[item.get(k) for k in keys] for item in data],
                            max_col_width=max_col_width,
                            empty_message=empty_message,
                        )
                    )
                else:
                    parts.extend(str(item) for item in data)
            else:
                parts.append(str(data))

        self.stdout.write("\n".join(parts) + "\n")
        self.stdout.flush()

    def write_text_output(
        self,
        text: str,
        output_path: str | None,
        *,
        structured_payload: dict[str, Any] | None = None,
    ) -> None:
        if output_path:
            target = Path(output_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            size = len(text.encode("utf-8"))
            payload = {
                **(structured_payload or {}),
                "written": str(target),
                "bytes": size,
            }
            self.emit(payload, kv=[("Written", str(target)), ("Bytes", size)])
            return
        if self.mode in {"json", "yaml"} and structured_payload is not None:
            self.emit(structured_payload)
            return
        self.stdout.write(text)
        if text and not text.endswith("\n"):
            self.stdout.write("\n")
        self.stdout.flush()

    def write_binary_output(
        self,
        content: bytes,
        output_path: str,
        *,
        extra: dict[str, Any] | None = None,
    ) -> None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        payload = {"written": str(target), "bytes": len(content), **(extra or {})}
        self.emit(payload, kv=[(k, v) for k, v in payload.items()])
