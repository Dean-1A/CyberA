from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from dispatcher_contracts import AgentRunSpecV1, ResultSubmission, canonical_sha256
from pydantic import ValidationError

from cyber_agent.core.projects.models import (
    Project,
    ProjectCapabilityUnavailable,
    ProjectType,
    new_project_id,
)
from cyber_agent.core.runs.models import ProjectRun, RunDraft
from cyber_agent.core.scenarios import ScenarioRegistry
from cyber_agent.persistence.database import Database, SchemaError, row_model
from cyber_agent.persistence.tables import metadata, render_schema
from tests.schema_contract import EXPECTED_TABLES


def project(kind="dast"):
    return Project(
        id=new_project_id(),
        project_type=kind,
        title="审计 🔎",
        status="active",
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )


def run():
    owner = project()
    spec = AgentRunSpecV1.create(
        run_id=f"{owner.id}/bootstrap/1",
        correlation={
            "project_id": owner.id,
            "scenario": "dast",
            "task_kind": "bootstrap",
        },
        worker_profile="worker",
        runtime={"kind": "docker", "profile": "code", "environment_key": owner.id},
        prompt="test",
        result_tools=[{"name": "submit", "input_schema": {"type": "object"}}],
    )
    return ProjectRun(
        spec=spec,
        run_id=spec.run_id,
        project_id=owner.id,
        scenario=owner.project_type,
        task_kind="bootstrap",
        worker_profile="worker",
        status="queued",
        spec_sha256=canonical_sha256(spec),
        created_at=owner.created_at,
        updated_at=owner.updated_at,
    )


def test_project_type_capabilities_gate_access():
    dast = project("dast")
    assert "interfaces" not in dast.capabilities and "code_graph" not in dast.capabilities
    for capability in ("fact_graph", "asset_inventory", "findings"):
        assert capability in dast.capabilities
        dast.require_capability(capability)
    with pytest.raises(ProjectCapabilityUnavailable):
        dast.require_capability("interfaces")
    dast.require_type(ProjectType.DAST)
    for invalid in ("whitebox", "sast_graph", "sast-graph", "poc-repro", "pentest"):
        with pytest.raises(ValidationError):
            project(invalid)
    assert len({new_project_id() for _ in range(100)}) == 100


@pytest.mark.parametrize(
    "field,value",
    [
        ("project_id", new_project_id()),
        ("task_kind", "judge"),
        ("worker_profile", "other"),
        ("spec_sha256", "a" * 64),
    ],
)
def test_run_identity_is_bound_to_frozen_spec(field, value):
    payload = run().model_dump()
    with pytest.raises(ValidationError, match="immutable spec"):
        ProjectRun.model_validate({**payload, field: value})


def test_result_committing_requires_recoverable_content():
    payload = run().model_dump()
    with pytest.raises(ValidationError, match="durable submission"):
        ProjectRun.model_validate({**payload, "status": "result_committing"})
    result = ResultSubmission(tool_name="submit", arguments={"receipt": {}})
    valid = ProjectRun.model_validate(
        {
            **payload,
            "status": "result_committing",
            "submission_id": "s1",
            "result": result,
            "payload_hash": canonical_sha256(result),
        }
    )
    assert valid.result == result
    with pytest.raises(ValidationError, match="result hash"):
        ProjectRun.model_validate({**valid.model_dump(), "payload_hash": "a" * 64})
    with pytest.raises(ValidationError, match="256 KiB"):
        RunDraft(spec=valid.spec, context={"oversize": "x" * 262144})


def test_mysql_only_constructor_and_redaction():
    for url in (
        "sqlite:///:memory:",
        "datas/graph.db",
        "postgresql://host/db",
        "mysql+pymysql://host",
    ):
        with pytest.raises(SchemaError):
            Database(url)
    db = Database("mysql+pymysql://user:secret-password@localhost/test")
    assert "secret-password" not in repr(db)
    db.dispose()


def test_investigation_openapi_name_preserves_business_paths():
    from fastapi import FastAPI

    from cyber_agent.scenarios.investigation.routes import router

    app = FastAPI()
    app.include_router(router)
    paths = app.openapi()["paths"]
    assert paths["/api/projects/{project_id}/facts"]["get"]["tags"] == ["investigation"]
    assert paths["/api/projects/{project_id}/intents"]["post"]["tags"] == [
        "investigation"
    ]


def test_schema_is_generated_and_contains_exactly_the_expected_tables():
    assert set(metadata.tables) == EXPECTED_TABLES
    assert Path("sql/mysql_schema.sql").read_text() == render_schema()
    assert all(table.primary_key.columns for table in metadata.tables.values())
    assert all(not table.foreign_keys for table in metadata.tables.values())
    assert (
        not {
            "assessments",
            "snapshots",
            "scans",
            "scenario_runs",
            "agent_events",
            "settings",
            "cybergym_intent_sources",
            "cybergym_intent_products",
            "sast_graph_candidate_assessments",
            "security_api_interfaces",
        }
        & metadata.tables.keys()
    )
    assert "spec_json" in metadata.tables["project_runs"].c
    assert "quota_pool" not in metadata.tables["projects"].c
    assert "edge_role" in metadata.tables["investigation_intent_edges"].c


def test_row_model_supports_driver_and_sqlalchemy_json():
    value = run()
    payload = value.model_dump()
    payload["pk_id"] = 1
    payload["spec_json"] = value.spec.model_dump_json()
    payload["context_json"] = {"work_item_ids": [1, 2]}
    payload["result_json"] = None
    for field in ("spec", "context", "result"):
        payload.pop(field)
    assert row_model(ProjectRun, payload).context == {"work_item_ids": [1, 2]}


def test_registry_is_static_and_rejects_duplicate_registration():
    adapter = SimpleNamespace(project_type=ProjectType.DAST)
    registry = ScenarioRegistry([adapter])
    assert registry.get(ProjectType.DAST) is adapter
    assert registry.project_types == (ProjectType.DAST,)
    with pytest.raises(ValueError, match="not enabled"):
        ScenarioRegistry([]).get(ProjectType.DAST)
    with pytest.raises(ValueError, match="duplicate"):
        ScenarioRegistry([adapter, adapter])
    source = "\n".join(
        path.read_text() for path in Path("cyber_agent/core").rglob("*.py")
    )
    assert "from cyber_agent.scenarios" not in source
    assert "import cyber_agent.scenarios" not in source
    assert "importlib.import_module" not in source


def test_core_has_no_http_framework_or_api_dependency():
    import ast

    for path in Path("cyber_agent/core").rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            assert not any(
                name == root or name.startswith(root + ".")
                for name in names
                for root in ("fastapi", "starlette", "cyber_agent.api")
            ), path


def test_scenario_services_raise_domain_errors_not_http_exceptions():
    # Route modules own HTTP; services raise core.errors mapped by api/errors.py.
    for path in Path("cyber_agent/scenarios").rglob("*.py"):
        if not path.name.endswith("routes.py"):
            assert "HTTPException" not in path.read_text(), path
