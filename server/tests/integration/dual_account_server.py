"""Business server for the sibling Dispatcher's opt-in dual_account E2E test."""

import json
import os
import sys
from pathlib import Path

import uvicorn
from dispatcher_contracts import AgentRunSpecV1, RuntimeSpec
from sqlalchemy import insert, inspect, update

from cyber_agent.app import create_app
from cyber_agent.core.projects.models import Project, new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import freeze_run
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import Database, apply_schema, utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.project_browser import tool_spec


def main():
    output, port, dispatcher = sys.argv[1:]
    db = Database(os.environ["CYBER_AGENT_SCHEMA_TEST_DATABASE_URL"])
    with db.connection() as conn:
        empty = not inspect(conn).get_table_names()
    if empty:
        apply_schema(db)
    db.verify_schema()
    now = utc_now()
    project = Project(
        id=new_project_id(),
        project_type="dast",
        title="双账号验收",
        status="active",
        created_at=now,
        updated_at=now,
    )
    config = DispatcherServerConfig(dispatcher, "client-secret", "callback-secret")
    runtime = RuntimeSpec(
        kind="docker",
        profile="dast-local",
        environment_key=f"cyber-agent/{project.id}",
    )
    specs = []
    with db.transaction() as conn:
        insert_project(conn, project)
        repo.create_project(
            conn,
            project,
            {"origin": "Loopback fixture", "goal": "Verify account isolation"},
        )
        conn.execute(
            update(repo.aggregate)
            .where(repo.aggregate.c.project_id == project.id)
            .values(
                runtime_spec_json=runtime.model_dump(mode="json"),
            )
        )
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=project.id,
                entry_url="http://127.0.0.1:18721/",
                entry_host="127.0.0.1",
            )
        )
        for step in ("i001", "i002"):
            repo.create_intent(
                conn,
                project.id,
                ["origin"],
                "Read private fixture",
                "user",
                requires_browser=True,
            )
            spec = AgentRunSpecV1.create(
                run_id=f"{project.id}/g001/execute/{step}",
                correlation={
                    "project_id": project.id,
                    "scenario": "dast",
                    "work_item_id": step,
                    "task_kind": "execute",
                },
                worker_profile="pi-primary",
                llm_model_id="model-a",
                runtime=runtime,
                execution={"browser_access": "project"},
                prompt={"text": "Verify the fixture"},
                live_tools=[tool_spec()],
                result_tools=[
                    {
                        "name": "finish_intent",
                        "description": "Finish",
                        "input_schema": {"type": "object"},
                    }
                ],
            )
            freeze_run(
                conn,
                project,
                RunDraft(
                    spec=spec,
                    work_ref=step,
                    context={"goal_id": "g001", "runtime_version": 1},
                ),
            )
            conn.execute(
                update(repo.intents)
                .where(
                    repo.intents.c.project_id == project.id, repo.intents.c.id == step
                )
                .values(claimed_run_id=spec.run_id)
            )
            specs.append(spec.model_dump(mode="json"))
    Path(output).write_text(json.dumps(specs))
    app = create_app(database=db, dispatcher_config=config, start_coordinator=False)
    uvicorn.run(app, host="127.0.0.1", port=int(port), access_log=False)


if __name__ == "__main__":
    main()
