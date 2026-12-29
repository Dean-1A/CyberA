from __future__ import annotations

from types import SimpleNamespace

from sqlalchemy.dialects import mysql

from cyber_agent.notifications.model_alerts import (
    THRESHOLD,
    ModelErrorAlerter,
    _failure_message,
    build_model_error_card,
)


class _Session:
    def __init__(self) -> None:
        self.cards: list[dict] = []

    def post(self, url, *, json, timeout):
        self.cards.append(json)
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"code": 0},
        )


class _Notifier:
    def __init__(self) -> None:
        self.session = _Session()

    def notify_card(self, payload):
        self.session.cards.append(payload)
        return True


class _Conn:
    """Minimal Connection double serving the windowed failure scan."""

    def __init__(self, rows: list[tuple[str, str, str]]) -> None:
        self._rows = rows
        self.info = {"cyber_agent_namespace": "ops"}
        self.statements: list = []

    def execute(self, statement):
        self.statements.append(statement)
        return SimpleNamespace(
            all=lambda: [
                SimpleNamespace(project_id=p, run_id=r, error_detail=d)
                for p, r, d in self._rows
            ]
        )


def _failures(count: int) -> list[tuple[str, str, str]]:
    return [
        (
            "proj_a" if index % 2 else "proj_b",
            f"proj_x/g001/execute/i{index:03d}",
            "terminated",
        )
        for index in range(count)
    ]


def test_failure_message_extracts_json_message_and_falls_back_to_raw() -> None:
    assert (
        _failure_message('{"source":"model_request","message":"Request timed out."}')
        == "Request timed out."
    )
    assert _failure_message("not-json") == "not-json"
    assert _failure_message(None) == "未知错误"


def test_model_error_card_lists_projects_and_samples() -> None:
    payload = build_model_error_card(
        _failures(4),
        project_titles={"proj_a": "示例SRC｜portal", "proj_b": "示例SRC｜admin"},
    )

    card = payload["card"]
    assert card["header"]["template"] == "red"
    assert card["header"]["title"]["content"] == "模型请求异常 · 4 个 Run 失败"
    assert card["header"]["subtitle"]["content"] == "CyberA  /  MODEL REQUEST ERRORS"
    fields = card["elements"][0]["fields"]
    assert any("近 10 分钟" in f["text"]["content"] for f in fields)
    assert any("2 个" in f["text"]["content"] for f in fields)
    projects_block = card["elements"][2]["text"]["content"]
    assert "示例SRC｜portal" in projects_block
    assert "示例SRC｜admin" in projects_block
    samples_block = card["elements"][3]["text"]["content"]
    assert "g001/execute/i000：terminated" in samples_block


def test_window_uses_finish_time_within_own_namespace() -> None:
    # Cleanup re-syncs long-finished Runs and refreshes updated_at; those old
    # failures must not count as a burst inside the window.
    conn = _Conn([])
    ModelErrorAlerter(_Notifier()).collect(conn)
    sql = str(
        conn.statements[0].compile(
            dialect=mysql.dialect(), compile_kwargs={"literal_binds": True}
        )
    )
    assert "project_runs.finished_at >=" in sql
    assert "projects.namespace = 'ops'" in sql


def test_alert_requires_threshold_then_cooldown_suppresses() -> None:
    ModelErrorAlerter.reset_for_tests()
    alerter = ModelErrorAlerter(_Notifier())
    conn = _Conn(_failures(THRESHOLD - 1))
    assert alerter.check(conn, project_titles={}) is False
    assert alerter._notifier.session.cards == []

    conn = _Conn(_failures(THRESHOLD))
    assert alerter.check(conn, project_titles={"proj_a": "A", "proj_b": "B"}) is True
    assert len(alerter._notifier.session.cards) == 1

    assert alerter.check(conn, project_titles={"proj_a": "A", "proj_b": "B"}) is False
    assert len(alerter._notifier.session.cards) == 1
    ModelErrorAlerter.reset_for_tests()
