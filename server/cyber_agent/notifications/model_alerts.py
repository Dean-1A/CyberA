"""Model-request failure alerting: windowed project_runs scan behind a cooldown.

Runs fail with `error_detail` from `source: model_request` whenever an upstream
model or the local egress path degrades; a burst inside the window means the
whole scenario slows to retries, which is exactly when a human should look.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from sqlalchemy import select
from sqlalchemy.engine import Connection

from cyber_agent.notifications.feishu import (
    FeishuNotifier,
    _card,
    _card_field,
    _cst,
    _escape_lark_markdown,
)
from cyber_agent.persistence.scope import project_scope
from cyber_agent.persistence.tables import project_runs

LOG = logging.getLogger(__name__)

WINDOW_MINUTES = 10
THRESHOLD = 3
COOLDOWN_SECONDS = 30 * 60
SAMPLE_LIMIT = 3


def _failure_message(error_detail: str | None) -> str:
    if not error_detail:
        return "未知错误"
    try:
        payload = json.loads(error_detail)
        message = payload.get("message")
        if isinstance(message, str) and message.strip():
            return message.strip()[:160]
    except ValueError:
        pass
    return error_detail[:160]


class ModelErrorAlerter:
    """Send at most one alert per cooldown; state is shared by all scenarios."""

    _last_sent_at: float | None = None

    def __init__(self, notifier: FeishuNotifier) -> None:
        self._notifier = notifier

    @classmethod
    def reset_for_tests(cls) -> None:
        cls._last_sent_at = None

    def collect(
        self, conn: Connection, *, now: datetime | None = None
    ) -> list[tuple[str, str, str]]:
        """Recent model-request run failures as (project_id, run_id, message)."""
        moment = now or datetime.now(timezone.utc)
        cutoff = moment - timedelta(minutes=WINDOW_MINUTES)
        rows = conn.execute(
            select(
                project_runs.c.project_id,
                project_runs.c.run_id,
                project_runs.c.error_detail,
            ).where(
                project_scope(conn, project_runs.c.project_id),
                project_runs.c.status == "failed",
                project_runs.c.error_detail.like("%model_request%"),
                project_runs.c.updated_at >= cutoff,
                # Cleanup re-syncs old terminal Runs and refreshes updated_at;
                # only a failure that finished inside the window is recent.
                project_runs.c.finished_at >= cutoff,
            )
        ).all()
        return [
            (row.project_id, row.run_id, _failure_message(row.error_detail))
            for row in rows
        ]

    def check(
        self,
        conn: Connection,
        *,
        project_titles: dict[str, str],
        now: datetime | None = None,
    ) -> bool:
        """Post one alert when the failure burst crosses the threshold."""
        failures = self.collect(conn, now=now)
        if len(failures) < THRESHOLD:
            return False
        moment = time.monotonic()
        last = self._last_sent_at
        if last is not None and moment - last < COOLDOWN_SECONDS:
            return False
        sent = self._notifier.notify_card(
            build_model_error_card(failures, project_titles=project_titles)
        )
        if sent:
            self.__class__._last_sent_at = moment
            LOG.warning(
                "Feishu model-error alert sent failures=%d window_minutes=%d",
                len(failures),
                WINDOW_MINUTES,
            )
        return sent


def build_model_error_card(
    failures: Sequence[tuple[str, str, str]],
    *,
    project_titles: dict[str, str],
    now: datetime | None = None,
) -> dict[str, Any]:
    moment = now or datetime.now(timezone.utc)
    per_project: dict[str, int] = {}
    for project_id, _, _ in failures:
        per_project[project_id] = per_project.get(project_id, 0) + 1
    samples = [
        f"{'/'.join(run_id.split('/')[1:])}：{_escape_lark_markdown(message)}"
        for _, run_id, message in failures[:SAMPLE_LIMIT]
    ]
    project_lines = "\n".join(
        f"- {_escape_lark_markdown(project_titles.get(project_id, project_id))}"
        f"（{count} 个 Run）"
        for project_id, count in sorted(
            per_project.items(), key=lambda item: -item[1]
        )
    )
    elements: list[dict[str, Any]] = [
        {
            "tag": "div",
            "fields": [
                _card_field("统计窗口", f"近 {WINDOW_MINUTES} 分钟"),
                _card_field("失败 Run", str(len(failures))),
                _card_field("涉及项目", f"{len(per_project)} 个"),
                _card_field("触发条件", f"≥{THRESHOLD} 个失败"),
            ],
        },
        {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**受影响项目**\n{project_lines}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": "**失败 Run 样本**\n" + "\n".join(f"- {s}" for s in samples)}},
        {
            "tag": "div",
            "text": {
                "tag": "lark_md",
                "content": (
                    "**处置建议**\n"
                    "连续模型请求失败通常意味着上游服务不稳或本机代理/出口网络抖动，"
                    "可先看 dispatcher 日志中的 model_request 记录定位是哪条链路。"
                ),
            },
        },
        {
            "tag": "note",
            "elements": [
                {
                    "tag": "plain_text",
                    "content": f"告警冷却 {COOLDOWN_SECONDS // 60} 分钟 · {_cst(moment, '%m-%d %H:%M')}",
                }
            ],
        },
    ]
    return _card(
        "red",
        f"模型请求异常 · {len(failures)} 个 Run 失败",
        "MODEL REQUEST ERRORS",
        elements,
    )
