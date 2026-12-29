from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from cyber_agent.notifications.feishu import (
    FeishuNotifier,
    TerminalProjectTracker,
    build_login_card,
    build_project_card,
    send_login_card,
)
from cyber_agent.notifications.models import ProjectSummary


def _project(status: str = "active") -> ProjectSummary:
    return ProjectSummary(
        id="proj_007",
        title="dast shop.example [full scan]",
        status=status,
        active_goal_id="g001" if status == "active" else None,
        created_at="2026-08-31T01:00:00Z",
        reason=None,
        fact_count=14,
        intent_count=9,
        working_intent_count=0,
        unclaimed_intent_count=0,
        hint_count=1,
        goal_count=1,
    )


def _project_with_findings(status: str) -> ProjectSummary:
    project = _project(status)
    project.finding_count = 7
    project.finding_severities = {"high": 2, "medium": 4, "low": 1}
    project.high_finding_titles = [
        "导出桶策略授予匿名 PutObject",
        "上传接口无鉴权直通公开读 OSS",
    ]
    return project


def test_completed_card_contains_terminal_report_and_project_link() -> None:
    payload = build_project_card(
        _project("completed"),
        public_url="https://cyber-agent.example/",
        now=datetime(2026, 8, 31, 3, 17, tzinfo=timezone.utc),
    )

    assert payload["msg_type"] == "interactive"
    card = payload["card"]
    assert card["header"]["template"] == "green"
    assert card["header"]["title"]["content"] == "任务完成 · 无安全发现"
    assert card["header"]["subtitle"]["content"] == "CyberA  /  TASK COMPLETE"
    fields = card["elements"][0]["fields"]
    assert "2 小时 17 分钟" in fields[2]["text"]["content"]
    assert "0 条" in card["elements"][2]["text"]["content"]
    assert "FACTS 14" in card["elements"][4]["elements"][0]["content"]
    assert "FINDINGS 0" in card["elements"][4]["elements"][0]["content"]
    assert card["elements"][-1]["actions"][0]["url"] == (
        "https://cyber-agent.example/projects/proj_007"
    )


def test_completed_card_lists_finding_severities_and_high_titles() -> None:
    payload = build_project_card(
        _project_with_findings("completed"),
        now=datetime(2026, 8, 31, 3, 17, tzinfo=timezone.utc),
    )

    card = payload["card"]
    assert card["header"]["title"]["content"] == "任务完成 · 7 条发现"
    findings_line = card["elements"][2]["text"]["content"]
    assert "高 2 · 中 4 · 低 1" in findings_line
    assert "定稿" not in findings_line and "暂定" not in findings_line
    high_block = card["elements"][3]["text"]["content"]
    assert "导出桶策略授予匿名 PutObject" in high_block
    assert "FINDINGS 7" in card["elements"][5]["elements"][0]["content"]


def test_timed_out_card_keeps_finding_count_title() -> None:
    payload = build_project_card(
        _project_with_findings("timed_out"),
        now=datetime(2026, 8, 31, 5, 0, tzinfo=timezone.utc),
    )

    card = payload["card"]
    assert card["header"]["template"] == "orange"
    assert card["header"]["title"]["content"] == "时间耗尽 · 7 条发现"
    assert "共 7 条" in card["elements"][2]["text"]["content"]


def test_failed_card_is_red_and_omits_action_without_public_url() -> None:
    payload = build_project_card(
        _project("failed"),
        now=datetime(2026, 8, 31, 5, 0, tzinfo=timezone.utc),
    )

    card = payload["card"]
    assert card["header"]["template"] == "red"
    assert card["header"]["title"]["content"] == "任务失败 · 已停止运行"
    assert all(element["tag"] != "action" for element in card["elements"])


def test_tracker_suppresses_startup_state_and_emits_each_transition_once() -> None:
    tracker = TerminalProjectTracker()

    assert tracker.observe([_project("active")]) == []
    completed = _project("completed")
    assert tracker.observe([completed]) == [completed]
    assert tracker.observe([completed]) == []

    assert tracker.observe([_project("active")]) == []
    failed = _project("failed")
    assert tracker.observe([failed]) == [failed]


def test_notifier_accepts_feishu_success_response() -> None:
    calls = []

    class Session:
        def post(self, url, *, json, timeout):
            calls.append((url, json, timeout))
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"StatusCode": 0, "StatusMessage": "success"},
            )

    notifier = FeishuNotifier(
        "https://open.feishu.cn/hook/test",
        timeout=2.5,
        session=Session(),
    )

    assert notifier.notify_project(_project("completed")) is True
    assert calls[0][0] == "https://open.feishu.cn/hook/test"
    assert calls[0][1]["msg_type"] == "interactive"
    assert calls[0][2] == 2.5


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf", "not-a-number"])
def test_timeout_configuration_must_be_finite_and_positive(monkeypatch, timeout):
    monkeypatch.setenv(
        "CYBER_AGENT_FEISHU_WEBHOOK_URL",
        "https://open.feishu.cn/open-apis/bot/v2/hook/test-only-secret",
    )
    monkeypatch.setenv("CYBER_AGENT_FEISHU_NOTIFICATION_TIMEOUT", timeout)
    with pytest.raises(ValueError):
        FeishuNotifier.from_env()


def test_login_pending_card_carries_reason_deadline_and_takeover_button() -> None:
    payload = build_login_card(
        "pending",
        project_id="proj_68ff",
        run_id="proj_68ff/g001/execute/i111",
        account="B",
        reason="OAuth code 兑换验证需要 account.tencent.com 登录",
        session_id="s-9f2c",
        expires_at=datetime(2026, 11, 10, 2, 30, tzinfo=timezone.utc).timestamp(),
        public_url="https://cyber-agent.example",
        now=datetime(2026, 11, 10, 2, 0, tzinfo=timezone.utc).timestamp(),
    )

    card = payload["card"]
    assert card["header"]["template"] == "orange"
    assert card["header"]["title"]["content"] == "需要人工登录 · 账号 B"
    fields = card["elements"][0]["fields"]
    assert "proj\\_68ff/g001/execute/i111" in fields[1]["text"]["content"]
    assert "10:30" in fields[2]["text"]["content"]
    assert "account.tencent.com" in card["elements"][2]["text"]["content"]
    assert card["elements"][-2]["actions"][0]["url"] == (
        "https://cyber-agent.example/login-browser/s-9f2c"
    )


def test_login_expired_card_is_grey_without_action() -> None:
    payload = build_login_card(
        "expired",
        project_id="proj_68ff",
        run_id=None,
        reason="登录",
    )

    card = payload["card"]
    assert card["header"]["template"] == "grey"
    assert card["header"]["title"]["content"] == "登录接管已超时 · 账号 A"
    assert all(element["tag"] != "action" for element in card["elements"])


def test_send_login_card_posts_once_configured_and_is_noop_without_webhook(
    monkeypatch,
) -> None:
    import cyber_agent.notifications.feishu as feishu_module

    calls = []

    class Session:
        def post(self, url, *, json, timeout):
            calls.append(json)
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"code": 0},
            )

    feishu_module._login_notifier.cache_clear()
    monkeypatch.delenv("CYBER_AGENT_FEISHU_WEBHOOK_URL", raising=False)
    assert (
        send_login_card(
            "pending", project_id="p", run_id="p/decide", reason="登录"
        )
        is False
    )
    assert calls == []

    feishu_module._login_notifier.cache_clear()
    notifier = FeishuNotifier("https://hook.example/x", session=Session())
    monkeypatch.setattr(feishu_module, "_login_notifier", lambda: notifier)
    assert (
        send_login_card(
            "pending",
            project_id="p",
            run_id="p/decide",
            reason="登录",
            account="B",
            session_id="s",
        )
        is True
    )
    assert calls[0]["card"]["header"]["template"] == "orange"
    assert calls[0]["card"]["header"]["title"]["content"] == "需要人工登录 · 账号 B"
