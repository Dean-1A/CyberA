from datetime import timedelta

import httpx
from dispatcher_contracts import ExecutionEnvironment, RunAttempt
from fastapi.testclient import TestClient
from sqlalchemy import update

from cyber_agent.app import create_app
from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import investigation_intents
from tests.integration.test_agent_budgets import start_execute
from tests.integration.test_orchestrator import open_completion_gates


def test_project_types_preferred_worker_and_validation(investigation_app):
    rig = investigation_app
    detail = rig.create(preferred_worker="custom-worker")
    project = detail["project"]
    assert project["project_type"] == "dast"
    assert project["preferred_worker"] == "custom-worker"
    assert "quota_pool" not in project
    assert project["capabilities"] == list(CAPABILITIES[ProjectType.DAST])
    for payload in (
        {"project_type": "whitebox"},
        {"project_type": "pentest"},
        {"user_id": "forged"},
    ):
        assert (
            rig.client.post(
                "/api/projects",
                json={
                    "project_type": "dast",
                    "title": "a",
                    "entry_url": "https://target.test/",
                    **payload,
                },
            ).status_code
            == 422
        )
    assert (
        rig.client.get("/api/projects?project_type=dast").json()[0]["id"]
        == project["id"]
    )
    assert (
        "text/html" in rig.client.get("/projects").headers["content-type"]
    )  # SPA, not the retired JSON API


def test_sandbox_links_are_proxied_without_exposing_runspec(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    rig.coordinator.reconcile_project(project_id)
    run_id = rig.dispatcher.specs[-1]["run_id"]
    rig.dispatcher.runs[run_id] = rig.dispatcher.runs[run_id].model_copy(
        update={
            "attempts": [
                RunAttempt(attempt=1, status="running", environment_id="env-1")
            ]
        }
    )
    rig.coordinator.sync_run(run_id)
    rig.dispatcher.get_environment = lambda environment_id: ExecutionEnvironment(
        id=environment_id,
        client_id="cyber-agent",
        runtime_kind="docker",
        runtime_profile="dast-local",
        state="active",
        external_id="sbx-1",
        spec_sha256="a" * 64,
        links={"code_server_url": "https://ide.test", "code_server_token": "ide-token"},
        created_at=utc_now(),
        updated_at=utc_now(),
        last_used_at=utc_now(),
    )
    result = rig.client.get(f"/api/projects/{project_id}/sandbox")
    assert result.status_code == 200
    assert result.json()["links"]["code_server_token"] == "ide-token"
    runs = rig.client.get(f"/api/projects/{project_id}/runs").json()["runs"]
    assert "spec" not in runs[0] and "context" not in runs[0]


def test_goal_intent_fact_chain_finalize_reopen_and_exports(
    investigation_app, monkeypatch
):
    open_completion_gates(monkeypatch)
    rig = investigation_app
    detail = rig.create()
    project_id = detail["project"]["id"]
    base = f"/api/projects/{project_id}"
    assert (
        rig.client.post(
            base + "/hints", json={"content": "inspect parser", "creator": "user"}
        ).status_code
        == 201
    )
    intent = rig.client.post(
        base + "/intents",
        json={
            "from_facts": ["origin"],
            "description": "manual exploration",
            "creator": "user",
        },
    ).json()
    assert intent["id"] == "i001"
    assert (
        rig.client.post(
            base + "/intents/i001/heartbeat", json={"worker": "manual"}
        ).status_code
        == 200
    )
    assert (
        rig.client.post(
            base + "/intents/i001/heartbeat", json={"worker": "other"}
        ).status_code
        == 409
    )
    response = rig.client.post(
        base + "/intents/i001/conclude",
        json={"worker": "manual", "fact": {"claim": "confirmed", "evidence": "trace"}},
    )
    assert response.status_code == 200
    assert response.json()["fact"]["id"] == "f001"
    for invalid in (["goal"], ["g001"], ["f999"], ["f001", "f001"]):
        assert rig.client.post(
            base + "/intents",
            json={
                "from_facts": invalid,
                "description": "bad sources",
                "creator": "user",
            },
        ).status_code in {404, 409}
    goal = rig.client.post(
        base + "/goals", json={"description": "second goal", "seed_facts": ["f001"]}
    ).json()
    assert goal["id"] == "g002"
    assert rig.client.get(base + "/goals").json()[0]["status"] == "abandoned"
    completed = rig.client.post(
        base + "/goals/g002/achieve",
        json={"from_facts": ["f001"], "description": "done", "worker": "user"},
    )
    assert completed.status_code == 200
    assert completed.json()["created_by_run_id"] is None
    assert rig.client.post(base + "/finalize").json()["status"] == "completed"
    reopened = rig.client.post(
        base + "/reopen",
        json={"creator": "reviewer", "fact": {"claim": "needs correction"}},
    ).json()
    # A reopened project queues for admission like a new one.
    assert reopened["project"]["status"] == "waiting"
    assert reopened["goal"]["status"] == "active"
    assert reopened["fact"]["id"] == "f002"
    assert reopened["intent"]["produced"] == ["f002"]
    text = rig.client.get(base + "/export").text
    assert "workspace_url" not in text
    assert "f002" in text
    assert rig.client.get(base + "/export?format=timeline").status_code == 200
    assert rig.client.get(base + "/export?format=report").status_code == 200
    assert rig.client.delete(base).status_code == 204
    assert rig.client.get(base).status_code == 404


def test_cleanup_failure_preserves_project_and_retry_is_safe(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    rig.coordinator.reconcile_project(project_id)
    cancel = rig.dispatcher.cancel_run

    def unavailable(*args, **kwargs):
        raise httpx.ConnectError("dispatcher unavailable")

    rig.dispatcher.cancel_run = unavailable
    assert rig.client.delete(f"/api/projects/{project_id}").status_code == 502
    assert (
        rig.client.get(f"/api/projects/{project_id}").json()["project"]["status"]
        == "paused"
    )
    with rig.db.connection() as conn:
        assert list_runs(conn, project_id)
    rig.dispatcher.cancel_run = cancel
    assert rig.client.delete(f"/api/projects/{project_id}").status_code == 204
    assert any(action == "destroy" for _, action in rig.dispatcher.cancelled)


def test_only_manual_intent_leases_expire(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    response = rig.client.post(
        f"/api/projects/{project_id}/intents",
        json={
            "from_facts": ["origin"],
            "description": "manual",
            "creator": "manual",
            "worker": "manual",
        },
    )
    assert response.status_code == 201
    manual_id = response.json()["id"]
    execution = start_execute(rig, project_id)
    with rig.db.transaction() as conn:
        conn.execute(
            update(investigation_intents)
            .where(investigation_intents.c.project_id == project_id)
            .values(last_heartbeat_at=utc_now() - timedelta(minutes=2))
        )
        owner = get_project(conn, project_id)
    rig.app.state.services.scenarios.get(ProjectType.DAST).advance_project(owner)
    intents = {
        item["id"]: item
        for item in rig.client.get(f"/api/projects/{project_id}/intents").json()
    }
    assert intents[manual_id]["worker"] is None
    assert intents[execution.work_ref]["worker"] == execution.worker_profile
    assert intents[execution.work_ref]["claimed_run_id"] == execution.run_id


def test_pause_resume_cancels_work_without_reusing_completed_id(investigation_app):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    rig.coordinator.reconcile_project(project_id)
    first = rig.dispatcher.specs[-1]["run_id"]
    assert (
        rig.client.put(
            f"/api/projects/{project_id}/status", json={"status": "paused"}
        ).status_code
        == 200
    )
    assert (
        rig.client.put(
            f"/api/projects/{project_id}/status", json={"status": "active"}
        ).status_code
        == 200
    )
    # Resuming re-enters the waiting queue; admit before reconciling.
    rig.coordinator._capacity_admission.refresh(rig.dispatcher)
    rig.coordinator._admit_waiting_projects()
    rig.coordinator.reconcile_project(project_id)
    assert rig.dispatcher.specs[-1]["run_id"] != first


def test_frontend_assets_are_served_from_factory_directory(
    core_database, tmp_path, monkeypatch
):
    for key in (
        "CYBER_AGENT_DISPATCHER_URL",
        "CYBER_AGENT_DISPATCHER_TOKEN",
        "CYBER_AGENT_DISPATCHER_CALLBACK_TOKEN",
    ):
        monkeypatch.delenv(key, raising=False)
    (tmp_path / "index.html").write_text("<h1>workspace</h1>")
    (tmp_path / "vendor.js").write_text("console.log('local')")
    with TestClient(
        create_app(
            database=core_database, frontend_dir=tmp_path, start_coordinator=False
        )
    ) as client:
        assert client.get("/").text == "<h1>workspace</h1>"
        assert client.get("/static/vendor.js").status_code == 200
        assert client.get("/health").json() == {"status": "ok"}
