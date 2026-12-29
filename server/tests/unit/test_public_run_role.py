"""Run API exposes task kind and keeps private and retired context fields private."""

import json
from types import SimpleNamespace

import pytest

from cyber_agent.api.routes import projects


@pytest.mark.parametrize("role", [None, "bootstrap", "coordinator", "audit", "poc"])
def test_runs_do_not_expose_private_or_retired_role(monkeypatch, role):
    context = {"private_capability": "must-stay-private"}
    if role is not None:
        context["sast_role"] = role
    run = SimpleNamespace(
        run_id="run1",
        scenario="dast",
        task_kind="decide" if role == "coordinator" else "execute",
        context=context,
        work_ref="i1",
        worker_profile="worker",
        environment_id=None,
        status="running",
        created_at=None,
        finished_at=None,
        error_detail=None,
        event_count=0,
        result=None,
        spec=SimpleNamespace(
            llm_model_id="m1",
            correlation=SimpleNamespace(parent_run_ids=[]),
            execution=SimpleNamespace(agent_budget=None, settlement=False),
        ),
    )
    monkeypatch.setattr(projects, "runs_for", lambda *args: [run])
    payload = projects.runs("p1", SimpleNamespace(coordinator=None))
    assert "sast_role" not in payload["runs"][0]
    assert payload["runs"][0]["task_kind"] == run.task_kind
    assert "must-stay-private" not in json.dumps(payload)
    assert "context" not in payload["runs"][0]
