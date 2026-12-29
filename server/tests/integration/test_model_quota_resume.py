"""Disposable MySQL + fake Dispatcher: quota takeover keeps business identity."""

import pytest
from dispatcher_contracts import RunStatus
from sqlalchemy import update

from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.repository import get_run, list_runs
from cyber_agent.persistence.tables import project_runs
from tests.integration.test_agent_budgets import latest, start_execute, yield_run
from tests.integration.test_stage_model_pools import set_pool
from tests.model_settings_support import capacity_example


def fault(rig, run, *, history=True):
    remote = rig.dispatcher.runs[run.run_id]
    rig.dispatcher.runs[run.run_id] = remote.model_copy(
        update={
            "status": RunStatus.FAILED,
            "error_code": "model_quota_exhausted",
            "error_detail": '{"kind":"quota_exhausted","source":"healthcheck","message":"usage balance exhausted","http_status":402}',
            "input_context_budget": 9000,
            "resumed_from_session": history,
        }
    )
    rig.coordinator.sync_run(run.run_id)


def configure_capacity(rig, monkeypatch, blocked):
    def snapshot():
        result = capacity_example()
        for entry in [*result.profiles, *result.models]:
            if entry.llm_model_id in blocked:
                for field in (
                    "key_capacity",
                    "key_available",
                    "effective_capacity",
                    "effective_available",
                ):
                    setattr(entry, field, 0)
        for entry in result.profiles:
            entry.input_context_budget = 9000
        if all(m.key_capacity == 0 for m in result.models):
            result.key_capacity = result.key_available = result.effective_capacity = (
                result.effective_available
            ) = 0
        return result

    monkeypatch.setattr(rig.dispatcher, "get_llm_capacity", snapshot)


@pytest.mark.parametrize("kind", ["decide", "execute", "execute_conclude"])
@pytest.mark.parametrize("history", [False, True])
@pytest.mark.parametrize("benchmark", ["investigation_app"])
def test_quota_switch_keeps_session_intent_and_is_idempotent(
    request, monkeypatch, kind, history, benchmark
):
    rig = request.getfixturevalue(benchmark)
    blocked = set()
    configure_capacity(rig, monkeypatch, blocked)
    set_pool(rig, "dast", "reason", ["model-reason", "model-explore"])
    set_pool(rig, "dast", "explore", ["model-explore", "model-reason"])
    project = rig.create()["project"]["id"]
    if kind == "decide":
        parent = latest(rig, project, kind)
    else:
        parent = start_execute(rig, project)
        if kind == "execute_conclude":
            yield_run(rig, parent)
            parent = latest(rig, project, kind)
    blocked.add(parent.spec.llm_model_id)
    fault(rig, parent, history=history)
    rig.coordinator.sync_run(parent.run_id)  # A second poll must not cancel parent.
    assert rig.dispatcher.runs[parent.run_id].status == RunStatus.FAILED
    child = latest(rig, project, kind)
    assert child.run_id != parent.run_id
    assert child.spec.resume_session_from == parent.run_id
    assert child.spec.llm_model_id != parent.spec.llm_model_id
    assert child.work_ref == parent.work_ref
    assert child.spec.runtime == parent.spec.runtime
    assert child.context["segment"] == parent.context["segment"]
    assert child.context["model_switch"]["reason"] == "quota_exhausted"
    if not history:
        assert child.spec.prompt.text == parent.spec.prompt.text, (
            "Unstarted session still needs original task"
        )
    with rig.db.connection() as conn:
        count = len(list_runs(conn, project))
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        assert len(list_runs(conn, project)) == count
        assert get_project(conn, project).status.value == "active"


def test_all_unavailable_ends_explicitly_even_with_zero_capacity(
    investigation_app, monkeypatch
):
    rig = investigation_app
    blocked = set()
    configure_capacity(rig, monkeypatch, blocked)
    set_pool(rig, "dast", "reason", ["model-reason", "model-explore"])
    project = rig.create()["project"]["id"]
    parent = latest(rig, project, "decide")
    fault(rig, parent)
    blocked.update(["model-reason", "model-explore", "model-bootstrap"])
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        assert get_project(conn, project).status.value == "failed"
        failed = get_run(conn, parent.run_id)
        assert failed.context["quota_no_alternative"] is True
        assert "替代模型" in failed.error_detail
        assert len(list_runs(conn, project)) == 1
    with rig.db.transaction() as conn:
        conn.execute(
            update(project_runs)
            .where(project_runs.c.run_id == parent.run_id)
            .values(environment_id="quota-env")
        )
    rig.dispatcher.environments["quota-env"] = "running"
    rig.coordinator.cleanup_project(project, destroy=True, preserve_quota=True)
    assert rig.dispatcher.environments["quota-env"] == "stopped"
    assert rig.dispatcher.runs[parent.run_id].status == RunStatus.FAILED
    with rig.db.connection() as conn:
        assert "替代模型" in get_run(conn, parent.run_id).error_detail


def test_quota_switch_never_falls_back_outside_the_stage_pool(
    investigation_app, monkeypatch
):
    rig = investigation_app
    blocked = set()
    configure_capacity(rig, monkeypatch, blocked)
    set_pool(rig, "dast", "reason", ["model-reason"])
    project = rig.create()["project"]["id"]
    parent = latest(rig, project, "decide")
    fault(rig, parent)
    blocked.add("model-reason")
    rig.coordinator.reconcile_project(project)
    with rig.db.connection() as conn:
        assert get_project(conn, project).status.value == "failed"
        assert len(list_runs(conn, project)) == 1
