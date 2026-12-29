from dispatcher_contracts import AgentRunSpecV1, canonical_sha256
from sqlalchemy import select, update

from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import freeze_run, list_runs
from cyber_agent.persistence.tables import project_runs
from cyber_agent.scenarios.investigation import repository as repo


def test_legacy_bootstrap_history_does_not_replace_new_decide(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    with rig.db.transaction() as conn:
        project, state = repo.scope(conn, project_id)
        old_spec = AgentRunSpecV1.create(
            run_id=f"{project_id}/{state['active_goal_id']}/bootstrap/i001",
            correlation={
                "project_id": project_id,
                "scenario": "dast",
                "task_kind": "bootstrap",
            },
            worker_profile="pi-primary",
            runtime={
                "kind": "docker",
                "profile": "dast-local",
                "environment_key": f"cyber-agent/{project_id}",
            },
            prompt="old prompt",
            result_tools=[{"name": "phase_complete", "input_schema": {}}],
        )
        old_run = freeze_run(
            conn,
            project,
            RunDraft(
                spec=old_spec,
                work_ref="i001",
                context={"goal_id": state["active_goal_id"]},
                tool_capability_hash=None,
            ),
        )
        conn.execute(
            update(project_runs)
            .where(project_runs.c.run_id == old_run.run_id)
            .values(status="succeeded")
        )
        before = conn.execute(
            select(project_runs.c.spec_json, project_runs.c.spec_sha256).where(
                project_runs.c.run_id == old_run.run_id
            )
        ).one()
    assert rig.coordinator.reconcile_project(project_id)
    with rig.db.connection() as conn:
        runs = list_runs(conn, project_id)
        after = conn.execute(
            select(project_runs.c.spec_json, project_runs.c.spec_sha256).where(
                project_runs.c.run_id == old_run.run_id
            )
        ).one()
    new = runs[-1]
    assert new.run_id != old_run.run_id
    assert new.task_kind == "decide"
    assert new.spec.llm_model_id == "model-reason"
    assert new.spec.resume_session_from is None
    assert new.spec.correlation.parent_run_ids == []
    assert new.spec.runtime.environment_key == f"cyber-agent/{project_id}"
    assert before == after
    assert before.spec_sha256 == canonical_sha256(old_spec)
