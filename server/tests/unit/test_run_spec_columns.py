"""State reads take the promoted RunSpec columns, never spec_json."""

from sqlalchemy import select, update

from cyber_agent.core.runs.repository import list_run_states
from cyber_agent.persistence.tables import project_runs
from tests.unit.scenarios.test_dast_ledger import PROJECT_A, store  # noqa: F401
from tests.unit.test_pi_report import report_rig  # noqa: F401


def states(conn):
    return {state.run_id: state for state in list_run_states(conn, PROJECT_A)}


def test_freeze_run_fills_columns_and_state_reads_use_them(report_rig):  # noqa: F811
    run_id = PROJECT_A + "/execute/i001"
    with report_rig.database.transaction() as conn:
        row = conn.execute(
            select(project_runs.c.llm_model_id, project_runs.c.browser_access).where(
                project_runs.c.run_id == run_id
            )
        ).one()
        assert (row.llm_model_id, row.browser_access) == ("old-model", None)
        # The column wins over the frozen spec: the spec is not consulted.
        conn.execute(
            update(project_runs)
            .where(project_runs.c.run_id == run_id)
            .values(llm_model_id="column-model", browser_access="project")
        )
        state = states(conn)[run_id]
        assert (state.llm_model_id, state.browser_access) == ("column-model", "project")

