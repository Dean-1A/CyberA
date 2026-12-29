"""Historical graph authorship is recovered from committed receipts, never time."""

from sqlalchemy import update

from cyber_agent.scenarios.investigation import repository as repo
from tests.integration.test_agent_budgets import start_execute


def test_old_step_author_is_visible_from_receipt_without_rewriting_history(
    investigation_app,
):
    rig = investigation_app
    project = rig.create()["project"]["id"]
    execute = start_execute(rig, project)
    with rig.db.transaction() as conn:
        original = repo.record(conn, repo.intents, project, execute.work_ref)
        author = original["created_by_run_id"]
        assert author
        conn.execute(
            update(repo.intents)
            .where(
                repo.intents.c.project_id == project,
                repo.intents.c.id == execute.work_ref,
            )
            .values(created_by_run_id=None)
        )
        unrelated = repo.create_intent(
            conn, project, ["origin"], "manual direction", "user"
        )
    with rig.db.connection() as conn:
        steps = {step["id"]: step for step in repo.detail(conn, project)["intents"]}
        assert steps[execute.work_ref]["created_by_run_id"] == author
        assert steps[unrelated["id"]]["created_by_run_id"] is None
        assert (
            repo.record(conn, repo.intents, project, execute.work_ref)[
                "created_by_run_id"
            ]
            is None
        )
