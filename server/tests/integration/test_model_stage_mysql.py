"""MySQL JSON stage routing must not mix ASCII/UTF-8 collations or scenarios."""

import pytest
from dispatcher_contracts import AgentRunSpecV1
from sqlalchemy import delete, update

from cyber_agent.core.model_settings import stage_models
from cyber_agent.core.projects.models import Project, new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import freeze_run
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_runs, projects


@pytest.mark.parametrize(
    "stored_stage,wanted,expected",
    [
        ("explore", "explore", ["m3", "m1", "m2"]),
        (None, "explore", ["m3", "m1", "m2"]),
        ("missing", "explore", ["m3", "m1", "m2"]),
    ],
)
def test_mysql_stage_rotation_keeps_role_and_scenario_boundaries(
    core_database, stored_stage, wanted, expected
):
    now = utc_now()
    owners = [
        Project(
            id=new_project_id(),
            project_type=kind,
            title="stage routing",
            status="active",
            created_at=now,
            updated_at=now,
        )
        for kind in ("dast", "dast", "dast")
    ]
    # The last owner stands in for another (e.g. retired) scenario's Runs.
    other = owners[2]

    def freeze(conn, owner, model, stage):
        context = {"model_pool_selection": True}
        if stage != "missing":
            context["model_stage"] = stage
        spec = AgentRunSpecV1.create(
            run_id=f"{owner.id}/execute/test",
            correlation={
                "project_id": owner.id,
                "scenario": owner.project_type.value,
                "task_kind": "execute",
            },
            worker_profile="test",
            llm_model_id=model,
            runtime={"kind": "docker", "profile": "code", "environment_key": owner.id},
            prompt="Test stage routing without running a model",
            result_tools=[{"name": "submit", "input_schema": {"type": "object"}}],
        )
        freeze_run(conn, owner, RunDraft(spec=spec, context=context))

    try:
        with core_database.transaction() as conn:
            for owner in owners:
                insert_project(conn, owner)
            freeze(conn, owners[0], "m2", stored_stage)
            freeze(
                conn,
                owners[1],
                "m1",
                "reason" if wanted != "reason" else "bootstrap",
            )
            freeze(conn, other, "m1", wanted)
            conn.execute(
                update(project_runs)
                .where(project_runs.c.project_id == other.id)
                .values(scenario="other")
            )
            assert (
                stage_models(
                    conn, "dast", wanted, pools={wanted: ["m1", "m2", "m3"]}
                )
                == expected
            )
    finally:
        with core_database.transaction() as conn:
            ids = [owner.id for owner in owners]
            conn.execute(delete(project_runs).where(project_runs.c.project_id.in_(ids)))
            conn.execute(delete(projects).where(projects.c.id.in_(ids)))
