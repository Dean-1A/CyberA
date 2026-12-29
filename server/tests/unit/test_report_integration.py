"""Report integration against project-scoped SQL and the mounted HTTP contract."""

import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import insert, update

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes import reports
from cyber_agent.core.projects.models import ProjectNotFound, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.reports.agent_report import overview, read_material
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.repository import scope as project_scope
from tests.unit.scenarios.test_dast_ledger import PROJECT_A, PROJECT_B
from tests.unit.scenarios.test_dast_ledger import store as store  # noqa: F401


@pytest.fixture
def report_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))
    return tmp_path


@pytest.mark.parametrize("project_type", list(ProjectType))
def test_report_tools_are_project_scoped_for_all_scenarios(store, project_type):
    with store.begin() as conn:
        conn.execute(
            update(t.projects)
            .where(t.projects.c.id == PROJECT_A)
            .values(project_type=project_type.value)
        )
        for index, project_id in enumerate((PROJECT_A, PROJECT_B), 1):
            conn.execute(
                insert(t.security_findings).values(
                    id=index,
                    project_id=project_id,
                    title=f"finding-{index}",
                    report=f"original report {index}",
                )
            )
            conn.execute(
                insert(t.investigation_finding_context).values(
                    finding_id=index,
                    project_id=project_id,
                    details_json={"impact": f"detail-{index}"},
                )
            )
            conn.execute(
                insert(t.investigation_finding_occurrences).values(
                    project_id=project_id,
                    finding_id=index,
                    payload_json={"summary": f"followup-{index}"},
                )
            )
            conn.execute(
                insert(t.investigation_facts).values(
                    project_id=project_id,
                    id="f001",
                    claim=f"fact-{index}",
                    evidence="Authorization: private-token\nHTTP 200",
                )
            )
        counts = overview(conn, PROJECT_A)
        finding = read_material(conn, PROJECT_A, "FINDING", "1")
        fact = json.loads(read_material(conn, PROJECT_A, "FACT", "f001"))
    assert counts["findings"] == 1 and counts["facts"] == 1
    assert "original report 1" in finding
    assert fact["claim"] == "fact-1"
    encoded = json.dumps([counts, finding, fact])
    assert "private-token" in encoded
    assert "followup-2" not in encoded
    assert "finding-2" not in encoded


def test_report_tools_do_not_bypass_namespace_ownership(store):
    with store.begin() as conn:
        conn.execute(
            update(t.projects)
            .where(t.projects.c.id == PROJECT_B)
            .values(namespace="other")
        )
        with pytest.raises(ProjectNotFound):
            overview(conn, PROJECT_B)
        for name, argument in (
            ("PROJECT", ""), ("FINDINGS", "0"), ("FINDING", "1"), ("FACTS", ""),
            ("FACT", "f001"), ("ASSETS", ""), ("ASSET", "asset_a"), ("FILE", "http.txt"),
        ):
            with pytest.raises(ProjectNotFound):
                read_material(conn, PROJECT_B, name, argument)


def test_finding_and_fact_expose_direct_producer_trajectory_links(store):
    with store.begin() as conn:
        conn.execute(insert(t.security_findings).values(id=1, project_id=PROJECT_A, title="linked", report="evidence"))
        source = {"run_id": PROJECT_A + "/execute/i001", "attempt": 1, "intent_id": "i001", "goal_id": "g001"}
        conn.execute(insert(t.investigation_finding_context).values(project_id=PROJECT_A, finding_id=1, details_json=source))
        conn.execute(insert(t.investigation_finding_occurrences).values(project_id=PROJECT_A, finding_id=1, payload_json={}, **source))
        conn.execute(insert(t.investigation_facts).values(project_id=PROJECT_A, id="f001", claim="proved", evidence="HTTP 200"))
        conn.execute(insert(t.investigation_intents).values(project_id=PROJECT_A, id="i001", goal_id="g001"))
        conn.execute(insert(t.investigation_intent_edges).values(project_id=PROJECT_A, intent_id="i001", fact_id="f001", edge_role="product"))
        finding = json.loads(read_material(conn, PROJECT_A, "FINDING", "1"))
        fact = json.loads(read_material(conn, PROJECT_A, "FACT", "f001"))
    assert finding["trajectory_sources"] == [{"run_id": source["run_id"], "attempt": 1, "step_id": "i001", "goal_id": "g001"}]
    assert fact["producer_steps"] == [{"step_id": "i001", "goal_id": "g001"}]


def test_report_reads_complete_findings_and_followup_material(store):
    body = "evidence " * 2000 + "FINDING_TAIL"
    with store.begin() as conn:
        for index in range(1, 41):
            conn.execute(insert(t.security_findings).values(
                id=index, project_id=PROJECT_A, title=f"owned-finding-{index}", report=body,
            ))
        conn.execute(insert(t.security_findings).values(
            id=100, project_id=PROJECT_B, title="foreign-finding", report="FOREIGN_REPORT",
        ))
        conn.execute(insert(t.investigation_finding_context).values(
            finding_id=1, project_id=PROJECT_A, details_json={"impact": "saved-context"},
        ))
        conn.execute(insert(t.investigation_finding_occurrences).values(
            finding_id=1, project_id=PROJECT_A, payload_json={"summary": "later-validation"},
        ))
        listing = read_material(conn, PROJECT_A, "FINDINGS", "0")
        finding = read_material(conn, PROJECT_A, "FINDING", "1")
        foreign = read_material(conn, PROJECT_A, "FINDING", "100")
    assert "owned-finding-40" in listing and "foreign-finding" not in listing
    assert body in finding
    assert "saved-context" in finding and "later-validation" in finding
    assert "FOREIGN_REPORT" not in foreign


def test_report_can_search_all_facts_and_read_withdrawal_history(store):
    from datetime import UTC, datetime

    evidence = "observation " * 2000 + "FACT_EVIDENCE_TAIL"
    with store.begin() as conn:
        for index in range(1, 41):
            conn.execute(insert(t.investigation_facts).values(
                project_id=PROJECT_A, id=f"f{index:03}",
                claim="claim " * 40 + f"CLAIM_TAIL_{index}", evidence=evidence,
                withdrawn_at=datetime.now(UTC) if index == 1 else None,
                withdrawn_reason="superseded by later evidence" if index == 1 else None,
            ))
        conn.execute(insert(t.investigation_facts).values(
            project_id=PROJECT_B, id="f001", claim="FOREIGN_FACT", evidence="foreign",
        ))
        found = read_material(conn, PROJECT_A, "FACTS", "claim")
        fact = json.loads(read_material(conn, PROJECT_A, "FACT", "f001"))
    assert "f040" in found and "CLAIM_TAIL_40" in found
    assert "FOREIGN_FACT" not in found
    assert fact["evidence"] == evidence
    assert fact["withdrawn_at"] and fact["withdrawn_reason"] == "superseded by later evidence"


def test_report_reads_project_background_and_task_progress(store, monkeypatch):
    monkeypatch.setattr(repo, "scope", project_scope)
    with store.begin() as conn:
        for project_id in (PROJECT_A, PROJECT_B):
            conn.execute(update(t.investigation_projects).where(
                t.investigation_projects.c.project_id == project_id
            ).values(origin_description=f"origin-{project_id}", workspace_url="private-download-capability"))
            conn.execute(insert(t.investigation_goals).values(
                project_id=project_id, id="g001", description=f"goal-{project_id}",
            ))
            conn.execute(insert(t.investigation_intents).values(
                project_id=project_id, id="i001", goal_id="g001", created_by_run_id="run-test",
                description="task " * 2000 + f"TASK_TAIL_{project_id}",
            ))
        material = json.loads(read_material(conn, PROJECT_A, "PROJECT", ""))
    assert material["origin"]["description"] == f"origin-{PROJECT_A}"
    assert material["goals"][0]["description"] == f"goal-{PROJECT_A}"
    assert material["steps"][0]["description"].endswith(f"TASK_TAIL_{PROJECT_A}")
    assert PROJECT_B not in json.dumps(material)
    assert "private-download-capability" not in json.dumps(material)


def test_report_reads_only_project_asset_memberships_and_observations(store):
    with store.begin() as conn:
        for suffix, project_id in (("a", PROJECT_A), ("b", PROJECT_B)):
            conn.execute(insert(t.investigation_assets).values(
                id=f"asset_{suffix}", kind="endpoint", label=f"endpoint-{suffix}",
                identity_json={"url": f"https://{suffix}.example/api"},
            ))
            conn.execute(insert(t.investigation_project_assets).values(
                project_id=project_id, asset_id=f"asset_{suffix}",
            ))
            conn.execute(insert(t.investigation_asset_observations).values(
                project_id=project_id, asset_id=f"asset_{suffix}",
                summary="observation " * 2000 + f"ASSET_TAIL_{suffix}",
            ))
        listing = read_material(conn, PROJECT_A, "ASSETS", "")
        asset = read_material(conn, PROJECT_A, "ASSET", "asset_a")
        foreign = read_material(conn, PROJECT_A, "ASSET", "asset_b")
    assert "endpoint-a" in listing and "endpoint-b" not in listing
    assert "ASSET_TAIL_a" in asset and "ASSET_TAIL_b" not in asset
    assert "endpoint-b" not in foreign


def test_shared_asset_keeps_other_projects_observations_private(store):
    with store.begin() as conn:
        conn.execute(insert(t.investigation_assets).values(
            id="shared_asset", kind="endpoint", label="shared endpoint",
            identity_json={"url": "https://shared.example/api"},
        ))
        for project_id in (PROJECT_A, PROJECT_B):
            conn.execute(insert(t.investigation_project_assets).values(
                project_id=project_id, asset_id="shared_asset",
            ))
            conn.execute(insert(t.investigation_asset_observations).values(
                project_id=project_id, asset_id="shared_asset", summary=f"private-{project_id}",
            ))
        result = read_material(conn, PROJECT_A, "ASSET", "shared_asset")
    assert f"private-{PROJECT_A}" in result
    assert f"private-{PROJECT_B}" not in result


def test_composition_root_mounts_only_durable_report_generation():
    from cyber_agent.app import create_app

    paths = create_app(start_coordinator=False).openapi()["paths"]
    assert "/api/projects/{project_id}/report/runs" in paths
    assert "/api/projects/{project_id}/report/final" not in paths
    assert "/api/projects/{project_id}/report/final/stream" not in paths


def test_profile_directory_http_contract_and_invalid_generation(store):
    container = SimpleNamespace(
        database=SimpleNamespace(connection=store.connect, namespace="default"),
        coordinator=SimpleNamespace(client=None),
    )
    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[services] = lambda: container
    with TestClient(app) as client:
        response = client.get(f"/api/projects/{PROJECT_A}/report/profiles")
        assert response.status_code == 200
        assert {p["id"] for p in response.json()["profiles"]} >= {"src-generic", "project-summary"}
        assert client.get("/api/projects/missing/report/profiles").status_code == 404
        response = client.post(f"/api/projects/{PROJECT_A}/report/runs",
                               json={"model_id": "m", "profile_id": "unknown-src"})
        assert response.status_code == 422


def test_report_material_preserves_original_values_by_default_and_can_explicitly_redact(store):
    with store.begin() as conn:
        conn.execute(insert(t.investigation_facts).values(project_id=PROJECT_A, id="f_raw", claim="raw proof", evidence='Authorization: original-token\n{"password":"original-password"}'))
        original = read_material(conn, PROJECT_A, "FACT", "f_raw")
        redacted = read_material(conn, PROJECT_A, "FACT", "f_raw", redact=True)
    assert "original-token" in original and "original-password" in original
    assert "original-token" not in redacted and "original-password" not in redacted
