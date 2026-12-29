"""All investigation read views use FGS, including projects without SubGoals."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
from cyber_agent.scenarios.investigation import repository as repo


@pytest.mark.parametrize(
    "project_type",
    list(ProjectType),
)
@pytest.mark.parametrize("has_subgoal", [False, True])
def test_detail_always_includes_subgoals(monkeypatch, project_type, has_subgoal):
    state = dict(
        asset_revision=0,
        origin_description="Existing project",
        phase="active",
        active_goal_id="g001",
        workspace_url=None,
    )
    monkeypatch.setattr(
        repo,
        "scope",
        lambda conn, project_id: (SimpleNamespace(project_type=project_type, status='active', capabilities=CAPABILITIES[project_type]), state),
    )
    subgoals = (
        [
            dict(
                pk_id=1,
                project_id="project-test",
                namespace="test",
                id="sg001",
                goal_id="g001",
                description="Investigate",
                status="open",
                evidence_facts_json=[],
            )
        ]
        if has_subgoal
        else []
    )
    monkeypatch.setattr(
        repo,
        "rows",
        lambda conn, table, project_id: subgoals if table is repo.subgoals else [],
    )
    conn = MagicMock()
    conn.execute.return_value.mappings.return_value = []

    detail = repo.detail(conn, "project-test")

    assert detail["subgoals"] == (
        [
            dict(
                id="sg001",
                goal_id="g001",
                description="Investigate",
                status="open",
                evidence_facts=[],
            )
        ]
        if has_subgoal
        else []
    )
