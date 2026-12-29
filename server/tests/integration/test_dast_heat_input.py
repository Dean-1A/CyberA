"""Normal blackboard and persisted model input against a disposable MySQL."""

from types import SimpleNamespace
from urllib.parse import quote

from dispatcher_contracts import AgentRunSpecV1, canonical_sha256
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, update

from cyber_agent.api.errors import install_errors
from cyber_agent.api.routes.projects import router
from cyber_agent.core.projects.models import new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.projects.service import ProjectService
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import freeze_run, get_run
from cyber_agent.persistence.tables import project_runs, projects
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE, EXECUTE
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario
from tests.binding_support import project_stub


def test_normal_blackboard_and_frozen_input_do_not_follow_later_graph_changes(core_database):
    scene = InvestigationScenario(core_database, SimpleNamespace(), DastBinding())
    scenarios = SimpleNamespace(get=lambda kind: scene)
    service = ProjectService(core_database, scenarios)
    app = FastAPI()
    install_errors(app)
    app.include_router(router)
    app.state.services = SimpleNamespace(database=core_database, projects=service)
    project = project_stub(id=new_project_id(), project_type="dast")
    other = project_stub(id=new_project_id(), project_type="dast")
    try:
        with core_database.transaction() as conn:
            for owner in (project, other):
                insert_project(conn, owner)
                repo.create_project(conn, owner, {"origin": "local fixture", "goal": "check bounded evidence"})
            settled = repo.create_intent(conn, project.id, ["origin"], "anonymous method controls", "fixture")
            repo.conclude(conn, project.id, settled["id"], "fixture", {
                "claim": "Anonymous 87/87 endpoints returned the same soft 401; logged-in object access remains untested",
                "evidence": "valid=87; attempted=87; actor=anonymous; method=actual HTTP method",
            })
            _, state = repo.scope(conn, project.id)
            goal_id = state["active_goal_id"]
            planner = scene._prompt(conn, project, state, DECIDE, None)
            spec = AgentRunSpecV1.create(
                run_id=project.id + "/g001/decide/local",
                correlation={"project_id": project.id, "scenario": "dast", "task_kind": DECIDE},
                worker_profile="fixture", runtime={"kind": "docker", "profile": "local", "environment_key": project.id},
                prompt=planner, result_tools=[{"name": "done", "input_schema": {"type": "object"}}],
            )
            draft = RunDraft(spec=spec, context={"goal_id": goal_id})
            saved = freeze_run(conn, project, draft)
            assert saved.spec_sha256 == canonical_sha256(spec)
            # A completed Decide has consumed the old event frontier.
            conn.execute(update(repo.aggregate).where(repo.aggregate.c.project_id == project.id)
                         .values(reason_checkpoint_revision=state["frontier_revision"]))
        with TestClient(app) as client:
            detail = client.get(f"/api/projects/{project.id}").json()
            assert "fgs_projection" not in detail
            assert client.get(f"/api/projects/{project.id}/heat").json()["cold_cards"]
            path = f"/api/projects/{project.id}/runs/{quote(spec.run_id, safe='')}/input"
            frozen = client.get(path)
            assert frozen.status_code == 200
            assert frozen.headers["cache-control"] == "no-store"
            assert frozen.json()["prompt"]["text"] == planner
            assert frozen.json()["spec_sha256"] == canonical_sha256(spec)
            assert frozen.json()["history_available"]
            assert not frozen.json()["session_history_available"]
            assert client.get(f"/api/projects/{other.id}/runs/{quote(spec.run_id, safe='')}/input").status_code == 404
            with core_database.transaction() as conn:
                fact_id = repo.detail(conn, project.id)["facts"][0]["id"]
                current = repo.create_intent(conn, project.id, [fact_id], "logged-in object control using old anonymous baseline", "fixture")
                _, state = repo.scope(conn, project.id)
                worker = scene._prompt(conn, project, state, EXECUTE, current)
                assert fact_id in worker
                assert "87/87" in worker
                assert freeze_run(conn, project, draft).spec_sha256 == saved.spec_sha256
            realtime = client.get(f"/api/projects/{project.id}/heat").json()
            assert settled["id"] in realtime["hot_steps"]
            assert fact_id in realtime["hot_facts"]
            assert client.get(path).json() == frozen.json()
            with core_database.transaction() as conn:
                conn.execute(update(project_runs).where(project_runs.c.run_id == spec.run_id)
                             .values(context_json={"goal_id": goal_id, "historical_import": {"source": "legacy"}}))
            imported = client.get(path).json()
            assert imported["historical_import"] and not imported["history_available"]
            assert "未确认" in imported["history_note"]
            assert imported["prompt"]["text"] == planner
            with core_database.transaction() as conn:
                conn.execute(update(repo.facts).where(repo.facts.c.project_id == project.id, repo.facts.c.id == fact_id).values(claim="Later bounded observation"))
                assert get_run(conn, spec.run_id).spec_sha256 == saved.spec_sha256
            assert client.get(path).json() == imported
    finally:
        with core_database.transaction() as conn:
            for owner in (project, other):
                conn.execute(delete(project_runs).where(project_runs.c.project_id == owner.id))
                repo.delete_project(conn, owner.id)
                conn.execute(delete(projects).where(projects.c.id == owner.id))
