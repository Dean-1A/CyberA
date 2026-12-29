from sqlalchemy.dialects.mysql import BIGINT, JSON

from cyber_agent.persistence.tables import (
    investigation_intents,
    investigation_projects,
    model_settings,
    project_runs,
)


def test_settings_and_exact_run_ownership_schema():
    assert set(model_settings.c.keys()) == {
        "id",
        "version",
        "stage_routes_json",
        "admission_json",
        "agent_runtime_json",
        "validated_dispatcher_version",
        "updated_at",
    }
    assert isinstance(model_settings.c.stage_routes_json.type, JSON)
    assert isinstance(model_settings.c.admission_json.type, JSON)
    assert isinstance(project_runs.c.context_json.type, JSON)
    assert isinstance(investigation_projects.c.frontier_revision.type, BIGINT)
    assert investigation_projects.c.frontier_revision.server_default.arg == "0"
    assert investigation_projects.c.reason_checkpoint_revision.nullable
    assert investigation_projects.c.reason_run_id.type.charset == "ascii"
    assert investigation_intents.c.claimed_run_id.type.charset == "ascii"
    assert not {
        "checkpoint_fact_count",
        "checkpoint_hint_count",
        "checkpoint_open_intent_count",
    } & set(investigation_projects.c.keys())
    index = next(
        i
        for i in investigation_intents.indexes
        if i.name == "idx_investigation_intents_frontier"
    )
    assert list(index.columns.keys()) == [
        "project_id",
        "concluded_at",
        "claimed_run_id",
    ]
