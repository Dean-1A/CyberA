from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

from cyber_agent.core.runs.coordinator import RunCoordinator, historical_terminal


def test_only_terminal_imports_are_read_only():
    assert historical_terminal(
        SimpleNamespace(
            status="succeeded", context={"historical_import": {"source": "legacy"}}
        )
    )
    assert not historical_terminal(
        SimpleNamespace(status="running", context={"historical_import": {}})
    )
    assert not historical_terminal(SimpleNamespace(status="succeeded", context={}))


def test_imported_history_never_contacts_dispatcher(monkeypatch):
    coordinator = RunCoordinator.__new__(RunCoordinator)
    coordinator.database = SimpleNamespace(connection=lambda: nullcontext(None))
    coordinator.client = Mock()
    coordinator.results = SimpleNamespace(run_kinds={})
    monkeypatch.setattr(
        "cyber_agent.core.runs.coordinator.get_run",
        lambda conn, run_id: SimpleNamespace(
            task_kind="execute", status="succeeded", context={"historical_import": {}}
        ),
    )
    coordinator.sync_run("historical-run", environment_action="destroy")
    assert coordinator.client.mock_calls == []
