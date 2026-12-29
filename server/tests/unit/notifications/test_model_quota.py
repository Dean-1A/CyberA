import json
from datetime import datetime, timezone

from cyber_agent.notifications.feishu import TerminalProjectTracker, build_project_card
from cyber_agent.notifications.models import ProjectSummary


def test_quota_interruption_does_not_claim_timeout_or_agent_failure():
    project = ProjectSummary(
        id="quota-project",
        title="DAST",
        status="failed",
        created_at=datetime.now(timezone.utc),
        failure_reason="model_quota_exhausted",
    )
    card = json.dumps(build_project_card(project), ensure_ascii=False)
    assert "模型额度不足" in card
    assert "无可用替代模型" in card
    assert "原会话与工件已保留" in card
    assert "未能在运行时限内完成" not in card


def test_active_model_switch_does_not_send_terminal_notification():
    tracker = TerminalProjectTracker()
    project = ProjectSummary(
        id="quota-project",
        title="DAST",
        status="active",
        created_at=datetime.now(timezone.utc),
    )
    assert tracker.observe([project]) == []
    assert tracker.observe([project]) == []
