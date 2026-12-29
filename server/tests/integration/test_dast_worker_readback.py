from types import SimpleNamespace

import pytest
from agent_dispatcher.api.dependencies import ApiDependencies
from agent_dispatcher.api.routes.runs import create_runs_router
from agent_dispatcher.persistence import Database as EventDatabase
from agent_dispatcher.persistence import agent_run_events, agent_runs
from dispatcher_contracts import AgentRunSpecV1, canonical_sha256
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import insert, update

from cyber_agent.core.projects.models import new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.runs.client import DispatcherClient, DispatcherServerConfig
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_runs
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.live_tools import owned_worker
from cyber_agent.scenarios.investigation.worker_readback import locate, read
from tests.binding_support import project_stub


def test_finished_step_reads_through_dispatcher_but_cannot_be_steered(core_database):
    remote = EventDatabase("sqlite:///:memory:")
    config = SimpleNamespace(
        namespace="default",
        clients={"cyber-agent": SimpleNamespace(token=SecretStr("test-token"))},
    )
    app = FastAPI()
    app.include_router(
        create_runs_router(
            config,
            SimpleNamespace(database=remote),
            ApiDependencies(config, approvals=None, classifier=None, daemon=None),
        )
    )
    client_config = DispatcherServerConfig(
        base_url="http://testserver", token="test-token", callback_token="test-callback"
    )
    now = utc_now()
    with (
        TestClient(app, headers={"Authorization": "Bearer test-token"}) as http,
        core_database.transaction() as conn,
    ):
        client = DispatcherClient(client_config, client=http)
        project = project_stub(id=new_project_id(), project_type="dast")
        insert_project(conn, project)
        repo.create_project(
            conn, project, {"origin": "controlled", "goal": "read saved evidence"}
        )
        step = repo.create_intent(conn, project.id, ["origin"], "verify access", "test")
        caller = SimpleNamespace(
            task_kind="decide", context={"goal_id": step["goal_id"]}
        )
        args = {"step_id": step["id"]}

        def read_step(arguments):
            return read(
                client,
                "test-key",
                "default",
                locate(conn, project, caller, arguments),
                arguments,
            )

        assert read_step(args)["status"] == "queued"
        rid = project.id + "/execute"
        spec = AgentRunSpecV1.create(
            run_id=rid,
            correlation={
                "project_id": project.id,
                "scenario": "dast",
                "task_kind": "execute",
            },
            worker_profile="pi",
            runtime={
                "kind": "docker",
                "profile": "test",
                "environment_key": project.id,
            },
            prompt="check the controlled resource",
            result_tools=[{"name": "done", "input_schema": {"type": "object"}}],
        )
        conn.execute(
            insert(project_runs).values(
                run_id=rid,
                project_id=project.id,
                scenario="dast",
                task_kind="execute",
                work_ref=step["id"],
                worker_profile="pi",
                status="succeeded",
                spec_json=spec.model_dump(mode="json"),
                spec_sha256=canonical_sha256(spec),
                context_json=caller.context,
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            update(repo.intents)
            .where(repo.intents.c.project_id == project.id)
            .values(
                concluded_at=now,
                execution_json={
                    "checkpoint": "private request denied",
                    "outcome": "completed",
                },
            )
        )
        body = "私有记录😀" * 1600
        with remote.transaction() as events:
            events.execute(
                insert(agent_runs).values(
                    id=rid,
                    namespace="default",
                    client_id="cyber-agent",
                    status="succeeded",
                    runtime_kind="docker",
                    spec_json="{}",
                    spec_sha256="0" * 64,
                    max_attempts=2,
                    created_at=now,
                    updated_at=now,
                )
            )
            events.execute(
                insert(agent_run_events),
                [
                    dict(
                        run_id=rid,
                        attempt=1 if i < 53 else 2,
                        seq=i,
                        kind="think",
                        content=body,
                        recorded_at=now,
                    )
                    for i in range(60)
                ],
            )
        latest = read_step(args)
        assert (
            latest["note_kind"] == "conclusion"
            and latest["note"] == "private request denied"
        )
        assert (
            latest["events"][-1]["seq"] == 59 and latest["events"][-1]["attempt"] == 2
        )
        assert read_step({"run_id": step["id"]})["events"] == latest["events"]
        assert read_step({"run_id": rid})["note"] == latest["note"]
        with pytest.raises(repo.SolvingConflict, match="worker is not running"):
            owned_worker(
                conn, project, caller, SimpleNamespace(arguments={"run_id": rid})
            )
        more = read_step({**args, "cursor": latest["older_cursor"]})
        assert more["events"][-1]["id"] + 1 == latest["events"][0]["id"]
        chunk = read_step({**args, "event_id": latest["events"][-1]["id"]})
        rest = read_step(
            {**args, "event_id": chunk["event_id"], "offset": chunk["next_offset"]}
        )
        assert chunk["content"] + rest["content"] == body
        archived = repo.create_fact(
            conn, project.id, {"claim": "legacy final result", "evidence": "fixture"}
        )
        conn.execute(
            update(repo.intents)
            .where(repo.intents.c.project_id == project.id)
            .values(execution_json={}, to_fact_id=archived["id"])
        )
        old = read_step(args)
        assert (old["note_kind"], old["note"]) == ("conclusion", "legacy final result")
        with pytest.raises(repo.SolvingConflict):
            locate(
                conn,
                project,
                SimpleNamespace(task_kind="decide", context={"goal_id": "other"}),
                args,
            )
        conn.rollback()
    remote.close()
