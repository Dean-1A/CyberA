"""Cost accounting and lifecycle tests with local, synthetic run records."""

from contextlib import nullcontext
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import AgentRunSpecV1, ResultSubmission, Run, canonical_sha256
from sqlalchemy import insert, select, update

from cyber_agent.core.projects.locks import ProjectLocks
from cyber_agent.core.projects.models import ProjectStatus
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.projects.service import ProjectService
from cyber_agent.core.runs.coordinator import RunCoordinator, usage_sync_pending
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import (
    RunConflict,
    finish_run,
    freeze_run,
    get_run,
    record_committing,
)
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import policy_engine, runtime_telemetry
from cyber_agent.scenarios.investigation.fgs import scheduler
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario
from tests.unit.scenarios.test_roadmap_integration import db_conn  # noqa: F401


@pytest.fixture
def accounting(db_conn, monkeypatch):  # noqa: F811
    conn, pid = db_conn
    # SQLite's DATETIME shim returns naive UTC. The MySQL driver adds the zone.
    now = utc_now().replace(tzinfo=None)
    monkeypatch.setattr("cyber_agent.core.projects.repository.utc_now", lambda: now)
    scenario = object.__new__(InvestigationScenario)
    scenario.binding = SimpleNamespace(
        timed_out=lambda *_: False,
        project_detail=lambda *_: {},
    )
    scenario.configured_timeout = lambda _: 7200
    scenario.draft_run = Mock(
        side_effect=AssertionError("budget must stop all new work")
    )
    policy_engine.save_policy(conn, pid, {"token_budget_limit": 100})
    return conn, pid, scenario


def _completed_run(conn, pid, **context):
    spec = AgentRunSpecV1.create(
        run_id=f"{pid}/billing/1",
        correlation={"project_id": pid, "scenario": "dast", "task_kind": "billing"},
        worker_profile="worker",
        runtime={"kind": "docker", "profile": "code", "environment_key": pid},
        prompt="test",
        result_tools=[{"name": "submit", "input_schema": {"type": "object"}}],
    )
    run = freeze_run(conn, get_project(conn, pid), RunDraft(spec=spec, context=context))
    conn.execute(
        update(t.project_runs)
        .where(t.project_runs.c.run_id == run.run_id)
        .values(status="running", environment_id="already-known")
    )
    result = ResultSubmission(tool_name="submit", arguments={})
    record_committing(
        conn,
        run,
        SimpleNamespace(
            submission_id="s1", result=result, payload_sha256=canonical_sha256(result)
        ),
    )
    finish_run(conn, run.run_id, "succeeded")
    return get_run(conn, run.run_id)


def _coordinator(conn, local, tokens):
    coordinator = RunCoordinator.__new__(RunCoordinator)
    coordinator.database = SimpleNamespace(
        connection=lambda: nullcontext(conn), transaction=lambda: nullcontext(conn)
    )
    coordinator.results = SimpleNamespace(run_kinds={})
    coordinator.locks = ProjectLocks()
    coordinator.client = Mock()
    coordinator.client.get_run.return_value = Run(
        id=local.run_id,
        client_id="cyber-agent",
        status="succeeded",
        spec_sha256=local.spec_sha256,
        correlation=local.spec.correlation,
        created_at=utc_now(),
        updated_at=utc_now(),
        usage={"input_tokens": tokens - 3, "output_tokens": 2, "cache_write_tokens": 1},
    )
    return coordinator


def _pending(conn, pid):
    return list(
        conn.scalars(
            select(t.project_runs.c.run_id).where(
                t.project_runs.c.project_id == pid, usage_sync_pending()
            )
        )
    )


@pytest.mark.parametrize("with_open_work", [False, True])
def test_callback_finishes_before_last_poll_then_hard_cap_pauses_once(
    accounting, with_open_work
):
    conn, pid, scenario = accounting
    if with_open_work:
        conn.execute(
            insert(t.investigation_intents).values(
                id="i001",
                project_id=pid,
                goal_id="g001",
                description="draft",
                creator="operator",
                created_at=utc_now(),
                execution_json={"checkpoint": "saved"},
            )
        )
    local = _completed_run(conn, pid, usage={"input_tokens": 20}, note="keep")
    assert _pending(conn, pid) == [local.run_id]
    # While final counters are unavailable, no paid jobs can be queued.
    assert scenario.reconcile(conn, get_project(conn, pid), 3) == []
    assert get_project(conn, pid).status == ProjectStatus.ACTIVE
    coordinator = _coordinator(conn, local, 100)
    coordinator.sync_run(local.run_id)
    coordinator.client.get_run.assert_called_once_with(local.run_id)
    assert not _pending(conn, pid)
    stored = get_run(conn, local.run_id)
    assert stored.context["note"] == "keep"
    assert stored.context["usage"]["input_tokens"] == 97
    assert stored.status == "succeeded"
    assert scenario.reconcile(conn, get_project(conn, pid), 3) == []
    paused = get_project(conn, pid)
    assert paused.status == ProjectStatus.PAUSED
    assert scenario.reconcile(conn, paused, 3) == []
    assert scenario.project_detail(conn, paused)["budget_stop"] == {
        "reason": "token_limit",
        "total_tokens": 100,
        "token_budget_limit": 100,
    }
    if with_open_work:
        row = (
            conn.execute(
                select(t.investigation_intents).where(
                    t.investigation_intents.c.project_id == pid
                )
            )
            .mappings()
            .one()
        )
        assert row["execution_json"] == {"checkpoint": "saved"}
        assert row["concluded_at"] is None
    policy_engine.save_policy(conn, pid, {"token_budget_limit": 150})
    assert "budget_stop" not in scenario.project_detail(conn, paused)
    assert get_project(conn, pid).status == ProjectStatus.PAUSED
    scenario.draft_run.assert_not_called()


def test_overdue_accounting_pauses_then_late_counters_clear_the_warning(accounting):
    conn, pid, scenario = accounting
    local = _completed_run(conn, pid)
    coordinator = _coordinator(conn, local, 75)
    final = coordinator.client.get_run.return_value
    coordinator.client.get_run.return_value = final.model_copy(
        update={"status": type(final.status)("running")}
    )
    coordinator.sync_run(local.run_id)
    assert _pending(conn, pid) == [local.run_id]
    conn.execute(
        update(t.project_runs)
        .where(t.project_runs.c.run_id == local.run_id)
        .values(
            finished_at=utc_now()
            - timedelta(seconds=runtime_telemetry.USAGE_GRACE_SECONDS + 1)
        )
    )
    assert scenario.expire_project(conn, get_project(conn, pid))
    paused = get_project(conn, pid)
    assert paused.status == ProjectStatus.PAUSED
    assert (
        scenario.project_detail(conn, paused)["budget_stop"]["reason"]
        == "usage_unavailable"
    )
    coordinator.client.get_run.return_value = final
    coordinator.sync_run(local.run_id)
    assert not _pending(conn, pid)
    assert "budget_stop" not in scenario.project_detail(conn, paused)
    assert get_project(conn, pid).status == ProjectStatus.PAUSED


def test_resume_rechecks_budget_before_requeueing_from_a_stale_page(accounting):
    conn, pid, scenario = accounting
    local = _completed_run(conn, pid)
    _coordinator(conn, local, 100).sync_run(local.run_id)
    assert scenario.expire_project(conn, get_project(conn, pid))
    service = ProjectService(
        SimpleNamespace(
            transaction=lambda: nullcontext(conn), snapshot=lambda: nullcontext(conn)
        ),
        SimpleNamespace(get=lambda kind: scenario),
    )
    with pytest.raises(RunConflict, match="Token"):
        service.status(pid, ProjectStatus.ACTIVE)
    assert get_project(conn, pid).status == ProjectStatus.PAUSED
    policy_engine.save_policy(conn, pid, {"token_budget_limit": 125})
    assert service.status(pid, ProjectStatus.ACTIVE).status == ProjectStatus.WAITING
    scenario.draft_run.assert_not_called()


@pytest.mark.parametrize("usage", [None, {}, {"cache_hit_rate": 0.5}])
def test_missing_final_usage_expires_polling_without_authorizing_more_spending(
    accounting,
    usage,
):
    conn, pid, scenario = accounting
    local = _completed_run(conn, pid, usage={"input_tokens": 15})
    coordinator = _coordinator(conn, local, 35)
    payload = coordinator.client.get_run.return_value.model_dump(exclude={"usage"})
    if usage is not None:
        payload["usage"] = usage
    coordinator.client.get_run.return_value = Run.model_validate(payload)
    coordinator.sync_run(local.run_id)
    assert _pending(conn, pid) == [local.run_id]
    assert get_run(conn, local.run_id).context["usage"]["input_tokens"] == 15
    conn.execute(
        update(t.project_runs)
        .where(t.project_runs.c.run_id == local.run_id)
        .values(finished_at=utc_now() - timedelta(days=1))
    )
    assert _pending(conn, pid) == []
    assert scenario.expire_project(conn, get_project(conn, pid))
    assert get_project(conn, pid).status == ProjectStatus.PAUSED
    scenario.draft_run.assert_not_called()


def test_partial_final_counters_do_not_erase_previous_measurements(accounting):
    conn, pid, scenario = accounting
    local = _completed_run(conn, pid, usage={"input_tokens": 97, "output_tokens": 1})
    coordinator = _coordinator(conn, local, 100)
    payload = coordinator.client.get_run.return_value.model_dump()
    payload["usage"] = {"output_tokens": 3}
    coordinator.client.get_run.return_value = Run.model_validate(payload)
    coordinator.sync_run(local.run_id)
    assert not _pending(conn, pid)
    final = get_run(conn, local.run_id).context["usage"]
    assert final["input_tokens"] == 97 and final["output_tokens"] == 3
    assert scenario.expire_project(conn, get_project(conn, pid))
    assert get_project(conn, pid).status == ProjectStatus.PAUSED


def test_explicit_zero_is_a_valid_final_usage_measurement(accounting):
    conn, pid, scenario = accounting
    local = _completed_run(conn, pid)
    coordinator = _coordinator(conn, local, 60)
    payload = coordinator.client.get_run.return_value.model_dump()
    payload["usage"] = {"input_tokens": 0, "output_tokens": 0}
    coordinator.client.get_run.return_value = Run.model_validate(payload)
    coordinator.sync_run(local.run_id)
    assert not _pending(conn, pid)
    assert get_run(conn, local.run_id).context["usage"]["input_tokens"] == 0
    assert not scenario.expire_project(conn, get_project(conn, pid))


def test_policy_wall_limit_uses_existing_timeout_and_outcome(accounting):
    conn, pid, scenario = accounting
    policy_engine.save_policy(conn, pid, {"wall_clock_limit_seconds": 60})
    conn.execute(
        update(t.projects).where(t.projects.c.id == pid).values(execution_seconds=65)
    )
    assert scenario.expire_project(conn, get_project(conn, pid))
    assert get_project(conn, pid).status == ProjectStatus.TIMED_OUT
    assert (
        conn.scalar(
            select(t.investigation_projects.c.deadline_budget_seconds).where(
                t.investigation_projects.c.project_id == pid
            )
        )
        == 60
    )
    assert conn.scalars(
        select(t.investigation_project_outcomes.c.run_status).where(
            t.investigation_project_outcomes.c.project_id == pid
        )
    ).all() == ["timed_out"]


def test_absent_output_counters_are_unknown_not_a_failed_measurement():
    branch = runtime_telemetry.compute_branch_efficiency(
        [
            {
                "run_id": "r1",
                "work_ref": "job1",
                "turns": 8,
                "usage": {"input_tokens": 150000},
            },
        ]
    )["branches"]["job1"]
    assert branch["useful_outputs"] is None
    assert branch["yield_efficiency"] is None
    assert not branch["low_yield"] and not branch["deprioritize"]
    assert branch["pivot_advice"] is None


def test_two_argument_expiration_and_legacy_budget_hooks_are_still_honored(monkeypatch):
    project = SimpleNamespace(id="local")
    scenario = SimpleNamespace(
        expire_project=lambda conn, project: True,
        is_budget_exhausted=lambda conn, project, state: True,
    )
    monkeypatch.setattr(scheduler.repo, "scope", lambda *a, **kw: (project, {}))
    assert scheduler.reconcile(scenario, None, project, 1) == []
    assert scheduler._budget_exhausted(scenario, None, project, {}, [])
