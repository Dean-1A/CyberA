"""A resumed attempt is told why the server rejected its last finish."""

from types import SimpleNamespace as NS

from cyber_agent.core.projects.models import ProjectType
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation.fgs import context as fgs_context
from cyber_agent.scenarios.investigation.fgs import pages
from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
)

# ------------------------------------------------- rejected finish in Context


def run_view(run_id, *, work_ref="i1", kind=EXECUTE, status="failed", code=None):
    return NS(
        run_id=run_id,
        work_ref=work_ref,
        task_kind=kind,
        status=status,
        context={"dispatcher_error_code": code} if code else {},
        error_detail="先用 record_audit_result 保存 entry_ids GET /a 的结论",
    )


def test_resumed_attempt_is_told_why_its_finish_was_rejected():
    rejected = run_view("r1", code="callback_rejected")
    note = fgs_context.rejected_finish([rejected], "i1")
    assert note.startswith("上次收尾被拒：") and "GET /a" in note
    # Only the task's own latest attempt, and only a rejection.
    assert fgs_context.rejected_finish([rejected], "i2") is None
    later = run_view("r2", code="worker_unhealthy")
    assert fgs_context.rejected_finish([rejected, later], "i1") is None
    decide = run_view("d1", work_ref="i1", kind=DECIDE, status="succeeded")
    assert fgs_context.rejected_finish([rejected, decide], "i1") == note


def test_generic_context_carries_the_rejection(monkeypatch):
    scenario = object.__new__(scenario_module.InvestigationScenario)
    scenario.project_type = ProjectType.DAST
    scenario.binding = NS(
        approval_profile=None, runtime_extras=lambda *a: {}
    )
    monkeypatch.setattr(
        repo, "detail", lambda conn, project_id: {"goals": [{"id": "g1", "description": "goal"}]}
    )
    monkeypatch.setattr(pages, "prompt_context", lambda *a, **kw: {})
    # No database here: the heat view publishes through one.
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    values = scenario._prompt_context(
        None,
        NS(id="p1", capabilities=[]),
        {"active_goal_id": "g1", "origin_description": "o"},
        EXECUTE,
        {"id": "i1", "description": "step"},
        [run_view("r1", code="callback_rejected")],
    )
    assert "上次收尾被拒" in values["runtime_context"]
