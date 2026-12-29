from __future__ import annotations

import functools
import logging
import math
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import quote

import httpx

from cyber_agent.notifications.models import ProjectSummary

LOG = logging.getLogger(__name__)
TERMINAL_STATUSES = frozenset({"completed", "failed", "timed_out"})
CHINA_STANDARD_TIME = timezone(timedelta(hours=8))


class TerminalProjectTracker:
    """Find terminal project transitions without replaying old events at startup."""

    def __init__(self) -> None:
        self._statuses: dict[str, str] | None = None

    def observe(self, projects: Iterable[ProjectSummary]) -> list[ProjectSummary]:
        items = list(projects)
        current = {project.id: project.status for project in items}
        if self._statuses is None:
            self._statuses = current
            return []

        transitions = [
            project
            for project in items
            if project.status in TERMINAL_STATUSES
            and self._statuses.get(project.id) != project.status
        ]
        self._statuses = current
        return transitions


class FeishuNotifier:
    def __init__(
        self,
        webhook_url: str,
        *,
        public_url: str | None = None,
        timeout: float = 5.0,
        session: httpx.Client | None = None,
    ) -> None:
        self._webhook_url = webhook_url
        self._public_url = public_url.rstrip("/") if public_url else None
        self._timeout = timeout
        self._session = session or httpx.Client()
        self._owns_session = session is None

    @property
    def public_url(self) -> str | None:
        return self._public_url

    @classmethod
    def from_env(cls) -> FeishuNotifier | None:
        webhook_url = os.environ.get("CYBER_AGENT_FEISHU_WEBHOOK_URL", "").strip()
        if not webhook_url:
            return None
        timeout_text = os.environ.get(
            "CYBER_AGENT_FEISHU_NOTIFICATION_TIMEOUT", "5"
        ).strip()
        try:
            timeout = float(timeout_text)
        except ValueError as exc:
            raise ValueError(
                "CYBER_AGENT_FEISHU_NOTIFICATION_TIMEOUT must be a number"
            ) from exc
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError(
                "CYBER_AGENT_FEISHU_NOTIFICATION_TIMEOUT must be finite and greater than zero"
            )
        public_url = os.environ.get("CYBER_AGENT_PUBLIC_URL", "").strip() or None
        return cls(webhook_url, public_url=public_url, timeout=timeout)

    def close(self) -> None:
        if self._owns_session:
            self._session.close()

    def notify_project(self, project: ProjectSummary) -> bool:
        if not self.notify_card(build_project_card(project, public_url=self._public_url)):
            return False
        LOG.info(
            "Feishu notification sent project=%s status=%s",
            project.id,
            project.status,
        )
        return True

    def notify_card(self, payload: dict[str, Any]) -> bool:
        """Post one interactive card; failures are logged, never raised."""
        try:
            response = self._session.post(
                self._webhook_url,
                json=payload,
                timeout=self._timeout,
            )
            response.raise_for_status()
            result = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            LOG.warning("Feishu notification failed error=%s", exc)
            return False

        error = _feishu_response_error(result)
        if error is not None:
            LOG.warning("Feishu notification rejected error=%s", error)
            return False
        return True


def build_project_card(
    project: ProjectSummary,
    *,
    public_url: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if project.status not in TERMINAL_STATUSES:
        raise ValueError(f"unsupported notification status: {project.status}")

    completed = project.status == "completed"
    timestamp = now or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    start = (
        timestamp - timedelta(seconds=project.execution_seconds)
        if project.execution_seconds is not None
        else project.created_at
    )
    elapsed = _format_elapsed(start, timestamp)
    finished_at = _cst(timestamp, "%Y-%m-%d %H:%M")

    if completed:
        template = "green"
        title = (
            f"任务完成 · {project.finding_count} 条发现"
            if project.finding_count
            else "任务完成 · 无安全发现"
        )
        subtitle = "TASK COMPLETE"
        status_text = "已完成"
        result_text = "任务已进入完成状态，PoC 与验证结果可在项目详情中查看。"
    elif project.status == "timed_out":
        template = "orange"
        title = f"时间耗尽 · {project.finding_count} 条发现"
        subtitle = "TIME LIMIT"
        status_text = "时间耗尽"
        result_text = "有效执行时间已用完。项目详情保留已上报发现、验证证据与未完成方向。"
    elif project.failure_reason == "model_quota_exhausted":
        template = "red"
        title = "任务中断 · 模型额度不足"
        subtitle = "MODEL UNAVAILABLE"
        status_text = "无可用替代模型"
        result_text = "模型额度耗尽，当前阶段没有已验证兼容的可用替代模型。任务已停止，原会话与工件已保留；这不是运行超时或题目探索结论。"
    else:
        template = "red"
        title = "任务失败 · 已停止运行"
        subtitle = "TASK FAILED"
        status_text = "运行失败"
        result_text = "执行发生故障并已停止，请查看时间线定位原因。"

    elements: list[dict[str, Any]] = [
        {
            "tag": "div",
            "fields": [
                _card_field("任务", project.title),
                _card_field("项目", project.id),
                _card_field("运行耗时", elapsed),
                _card_field("最终状态", status_text),
            ],
        },
        {"tag": "hr"},
        {
            "tag": "div",
            "text": {
                "tag": "lark_md",
                "content": f"**安全发现**\n{_findings_line(project)}",
            },
        },
    ]
    if project.high_finding_titles:
        listed = "\n".join(
            f"- {_escape_lark_markdown(title)}"
            for title in project.high_finding_titles[:3]
        )
        elements.append(
            {
                "tag": "div",
                "text": {"tag": "lark_md", "content": f"**高危发现**\n{listed}"},
            }
        )
    elements.extend(
        [
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": f"**任务结果**\n{result_text}",
                },
            },
            {
                "tag": "note",
                "elements": [
                    {
                        "tag": "plain_text",
                        "content": (
                            f"FACTS {project.fact_count}   ·   "
                            f"INTENTS {project.intent_count}   ·   "
                            f"FINDINGS {project.finding_count}   ·   {finished_at}"
                        ),
                    }
                ],
            },
        ]
    )

    detail_url = _project_url(public_url, project.id)
    if detail_url is not None:
        elements.append(
            _button("查看任务详情", "primary" if completed else "danger", detail_url)
        )

    return _card(template, title, subtitle, elements)


def _card_field(label: str, value: str) -> dict[str, Any]:
    return {
        "is_short": True,
        "text": {
            "tag": "lark_md",
            "content": f"**{label}**\n{_escape_lark_markdown(value)}",
        },
    }


_SEVERITY_LABELS = (("critical", "严重"), ("high", "高"), ("medium", "中"), ("low", "低"))


def _findings_line(project: ProjectSummary) -> str:
    """One compact findings line: severity breakdown."""
    if not project.finding_count:
        return "0 条"
    parts = [
        f"{label} {project.finding_severities.get(key, 0)}"
        for key, label in _SEVERITY_LABELS
        if project.finding_severities.get(key, 0)
    ]
    breakdown = " · ".join(parts) or "待分级"
    return f"共 {project.finding_count} 条：{breakdown}"


def _escape_lark_markdown(value: str) -> str:
    text = " ".join(value.split())
    for character in ("\\", "`", "*", "_", "~", "[", "]"):
        text = text.replace(character, f"\\{character}")
    return text[:160]


def _format_elapsed(created_at: str, now: datetime) -> str:
    created = _parse_datetime(created_at)
    if created is None:
        return "未知"
    seconds = max(0, int((now.astimezone(timezone.utc) - created).total_seconds()))
    minutes = seconds // 60
    if minutes < 1:
        return "不足 1 分钟"
    hours, minutes = divmod(minutes, 60)
    if hours < 1:
        return f"{minutes} 分钟"
    if minutes == 0:
        return f"{hours} 小时"
    return f"{hours} 小时 {minutes} 分钟"


def _parse_datetime(value: str | datetime) -> datetime | None:
    if isinstance(value, datetime):
        parsed = (
            value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        )
        return parsed.astimezone(timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _project_url(public_url: str | None, project_id: str) -> str | None:
    if not public_url:
        return None
    return f"{public_url.rstrip('/')}/projects/{quote(project_id, safe='')}"


def _login_url(public_url: str | None, session_id: str | None) -> str | None:
    if not public_url or not session_id:
        return None
    return f"{public_url.rstrip('/')}/login-browser/{quote(session_id, safe='')}"


def _cst(moment: datetime, fmt: str) -> str:
    return moment.astimezone(CHINA_STANDARD_TIME).strftime(fmt) + " CST"


def _button(label: str, kind: str, url: str) -> dict[str, Any]:
    return {
        "tag": "action",
        "actions": [
            {
                "tag": "button",
                "text": {"tag": "plain_text", "content": label},
                "type": kind,
                "url": url,
            }
        ],
    }


def _card(
    template: str, title: str, subtitle: str, elements: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {
                "template": template,
                "title": {"tag": "plain_text", "content": title},
                "subtitle": {"tag": "plain_text", "content": f"CyberA  /  {subtitle}"},
            },
            "elements": elements,
        },
    }


def _feishu_response_error(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return "unexpected response body"
    if "code" in payload and payload["code"] != 0:
        return str(payload.get("msg") or payload["code"])
    if "StatusCode" in payload and payload["StatusCode"] != 0:
        return str(payload.get("StatusMessage") or payload["StatusCode"])
    return None


def build_login_card(
    status: str,
    *,
    project_id: str,
    run_id: str | None,
    reason: str,
    account: str = "A",
    session_id: str | None = None,
    expires_at: float | None = None,
    public_url: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Card for a human login takeover request: `pending` needs action, `expired` reports a miss."""
    pending = status == "pending"
    if pending:
        template = "orange"
        title = f"需要人工登录 · 账号 {account}"
        subtitle = "LOGIN REQUIRED"
        headline = (
            "执行中的 Run 已暂停，等待你在项目浏览器里完成登录。"
            "不处理将在到期后自动放弃，相关验证记为缺口。"
        )
    else:
        template = "grey"
        title = f"登录接管已超时 · 账号 {account}"
        subtitle = "LOGIN EXPIRED"
        headline = "这次登录接管请求到期了。项目还在运行；需要时会重新发起，请留意下一张卡片。"

    fields = [
        _card_field("项目", project_id),
        _card_field("Run", run_id or "—"),
    ]
    if pending and expires_at is not None:
        deadline = datetime.fromtimestamp(expires_at, tz=timezone.utc)
        fields.append(_card_field("截止时间", _cst(deadline, "%H:%M")))
    elements: list[dict[str, Any]] = [
        {"tag": "div", "fields": fields},
        {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**登录原因**\n{reason}"}},
        {
            "tag": "div",
            "text": {"tag": "lark_md", "content": f"**说明**\n{headline}"},
        },
    ]
    takeover_url = _login_url(public_url, session_id) if pending else None
    if takeover_url is not None:
        elements.append(_button("打开接管页面", "primary", takeover_url))
    moment = (
        datetime.fromtimestamp(now, tz=timezone.utc)
        if now is not None
        else datetime.now(timezone.utc)
    )
    elements.append(
        {
            "tag": "note",
            "elements": [
                {
                    "tag": "plain_text",
                    "content": f"人工接管请求 · {_cst(moment, '%m-%d %H:%M')}",
                },
            ],
        }
    )
    return _card(template, title, subtitle, elements)


@functools.cache
def _login_notifier() -> FeishuNotifier | None:
    """The env-configured notifier for login cards, built once per process."""
    try:
        return FeishuNotifier.from_env()
    except ValueError as exc:
        LOG.warning("Feishu login notifications disabled error=%s", exc)
        return None


def send_login_card(
    status: str,
    *,
    project_id: str,
    run_id: str | None,
    reason: str,
    account: str = "A",
    session_id: str | None = None,
    expires_at: float | None = None,
) -> bool:
    """Post one login card through the env-configured notifier; no-op unconfigured."""
    notifier = _login_notifier()
    if notifier is None:
        return False
    sent = notifier.notify_card(
        build_login_card(
            status,
            project_id=project_id,
            run_id=run_id,
            reason=reason,
            account=account,
            session_id=session_id,
            expires_at=expires_at,
            public_url=notifier.public_url,
        )
    )
    if sent:
        LOG.info(
            "Feishu login notification sent status=%s project=%s",
            status,
            project_id,
        )
    return sent


def notify_login_request(status: str, **fields: Any) -> None:
    """Best-effort Feishu card for a human login request; never blocks the caller.

    Login waits are the one moment a project silently blocks on a human, so the
    card is pushed from the takeover path itself. `fields` are
    `send_login_card`'s keywords. Without CYBER_AGENT_FEISHU_WEBHOOK_URL
    configured this is a no-op.
    """
    if _login_notifier() is None:
        return
    threading.Thread(
        target=send_login_card, args=(status,), kwargs=fields, daemon=True
    ).start()
