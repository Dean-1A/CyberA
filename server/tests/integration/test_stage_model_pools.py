"""阶段模型池：轮询、饱和等待、冻结续接；不触发真实模型请求。"""


from cyber_agent.core.model_settings import ModelSettingsStore, SettingsChange
from cyber_agent.core.runs.coordinator import RunCoordinator
from cyber_agent.core.runs.repository import list_runs
from tests.model_settings_support import directory_example


def set_pool(rig, scenario, stage, pool):
    store = ModelSettingsStore(rig.db)
    before = store.get()
    routes = before.stage_routes
    routes.setdefault(scenario, {})[stage] = pool
    return store.apply(
        SettingsChange(
            expected_version=before.version,
            stage_routes=routes,
            admission=before.admission,
        ),
        directory_example(),
    )


def test_round_robin_is_shared_across_projects_and_survives_coordinator_restart(
    investigation_app,
):
    rig = investigation_app
    set_pool(rig, "dast", "reason", ["model-bootstrap", "model-explore"])
    projects = [rig.create()["project"]["id"] for _ in range(3)]
    for project in projects[:2]:
        assert rig.coordinator.reconcile_project(project)
    restarted = RunCoordinator(
        rig.db,
        rig.app.state.services.scenarios,
        rig.coordinator.config,
        client=rig.dispatcher,
    )
    try:
        assert restarted.reconcile_project(projects[2])
    finally:
        restarted.close()
    with rig.db.connection() as conn:
        models = [list_runs(conn, project)[0].spec.llm_model_id for project in projects]
    assert models == ["model-bootstrap", "model-explore", "model-bootstrap"]


def test_public_llm_models_lists_directory_without_secrets(investigation_app):
    rig = investigation_app
    response = rig.client.get("/api/llm/models")
    assert response.status_code == 200
    models = response.json()["models"]
    ids = {model["llm_model_id"] for model in models}
    assert {"model-bootstrap", "model-reason", "model-explore"} <= ids
    assert all(
        set(model) == {"llm_model_id", "display_name", "available"} for model in models
    )
