"""Server owns stage selection; Dispatcher alone owns credentials and Key quotas."""

from contextlib import nullcontext
from threading import RLock
from typing import Annotated, Literal

from dispatcher_contracts.registry import LlmIdentifier
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import and_, insert, or_, select, update

from cyber_agent.core.agent_runtime import AgentRuntimeSettings
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import model_settings, project_runs

Limit = Annotated[int, Field(strict=True, ge=0, le=100000)]
# 场景登记的唯一来源在 agent_runtime（无依赖的底层模块）；
# 这里 re-export 供路由与测试使用。
from cyber_agent.core.agent_runtime import SCENARIO_STAGES, ScenarioName  # noqa: E402

# Dispatcher's approval classifier pool (RunSpec.approval_model_ids, max 8).
APPROVAL_STAGE = "approval"
APPROVAL_POOL_LIMIT = 8


def validate_stage_routes(stage_routes):
    for scenario, routes in stage_routes.items():
        if (
            scenario not in SCENARIO_STAGES
            or not routes.keys() <= SCENARIO_STAGES[scenario]
        ):
            raise ValueError("unknown model selection stage")
        if any(len(pool) != len(set(pool)) for pool in routes.values()):
            raise ValueError("duplicate model in stage pool")
        if len(routes.get(APPROVAL_STAGE, [])) > APPROVAL_POOL_LIMIT:
            raise ValueError("approval stage allows at most 8 models")


class SettingsError(ValueError):
    def __init__(self, code, status=422, message=None):
        self.code, self.status = code, status
        self.message = message or code
        super().__init__(code)


class ScenarioAdmission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_active_runs: Limit | Literal["auto"] = "auto"
    max_running_projects: Limit = 5
    project_run_limit: Annotated[int, Field(strict=True, ge=1, le=64)] = 2


class Admission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_active_runs: Limit | Literal["auto"] = "auto"
    max_running_projects: Limit = 5
    scenarios: dict[ScenarioName, ScenarioAdmission] = Field(
        default_factory=dict
    )

    def for_scenario(self, name: str) -> ScenarioAdmission:
        return self.scenarios.get(name) or ScenarioAdmission()


class SettingsDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    stage_routes: dict[
        str, dict[str, Annotated[list[LlmIdentifier], Field(max_length=32)]]
    ] = Field(default_factory=dict)
    admission: Admission = Field(default_factory=Admission)
    agent_runtime: AgentRuntimeSettings = Field(default_factory=AgentRuntimeSettings)

    @field_validator("stage_routes", mode="before")
    @classmethod
    def single_models_to_pools(cls, value):
        if not isinstance(value, dict):
            return value
        return {
            scenario: {
                stage: [models] if isinstance(models, str) else models
                for stage, models in routes.items()
            }
            if isinstance(routes, dict)
            else routes
            for scenario, routes in value.items()
        }

    @model_validator(mode="after")
    def known_stages(self):
        validate_stage_routes(self.stage_routes)
        return self


class SettingsChange(SettingsDocument):
    expected_version: Annotated[int, Field(strict=True, ge=0)]


class SettingsView(SettingsDocument):
    version: int = 0
    validated_dispatcher_version: int | None = None


def load_settings(conn):
    row = (
        conn.execute(select(model_settings).where(model_settings.c.id == 1))
        .mappings()
        .first()
    )
    if row is None:
        return SettingsView()
    routes = dict(row["stage_routes_json"])
    return SettingsView(
        version=row["version"],
        stage_routes=routes,
        admission=row["admission_json"],
        agent_runtime=row["agent_runtime_json"] or AgentRuntimeSettings(),
        validated_dispatcher_version=row["validated_dispatcher_version"],
    )


def _model_stage(kind):
    kind = kind.removesuffix("_conclude")
    return {"decide": "reason", "execute": "explore"}.get(kind, kind)


def _last_stage_model(conn, scenario, matching_stage):
    # Page through idx_project_runs_rotation (scenario, created_at, pk_id) first.
    # Filtering JSON before LIMIT makes MySQL read every historical RunSpec,
    # which can outlive the admission snapshot and repeatedly roll back an
    # otherwise ready batch.
    order = (project_runs.c.created_at.desc(), project_runs.c.pk_id.desc())
    recent = select(project_runs.c.pk_id, project_runs.c.created_at).where(
        project_runs.c.scenario == scenario
    )
    while True:
        page = conn.execute(recent.order_by(*order).limit(64)).all()
        if not page:
            return None
        match = conn.execute(
            select(project_runs.c.pk_id, project_runs.c.llm_model_id)
            .where(
                project_runs.c.pk_id.in_([row.pk_id for row in page]),
                matching_stage,
                project_runs.c.context_json["model_pool_selection"]
                .as_boolean()
                .is_(True),
            )
            .order_by(*order)
            .limit(1)
        ).first()
        if match is not None:
            return match.llm_model_id
        last = page[-1]
        recent = recent.where(
            or_(
                project_runs.c.created_at < last.created_at,
                and_(
                    project_runs.c.created_at == last.created_at,
                    project_runs.c.pk_id < last.pk_id,
                ),
            )
        )


def stage_models(conn, scenario, kind, selected=()):
    """Round-robin after the last fresh allocation, persisted with the frozen Run."""
    stage = _model_stage(kind)
    models = load_settings(conn).stage_routes.get(scenario, {}).get(stage, [])
    if len(models) < 2:
        return models
    last = next(
        (
            draft.spec.llm_model_id
            for draft in reversed(selected)
            if draft.context.get("model_pool_selection")
            and draft.spec.correlation.scenario == scenario
            and (
                _model_stage(
                    draft.context.get("model_stage", draft.spec.correlation.task_kind)
                )
            )
            == stage
        ),
        None,
    )
    if last is None:
        # Runs record their task kind as model_stage; it maps to this stage.
        aliases = {stage, f"{stage}_conclude"}
        task_kind = {"reason": "decide", "explore": "execute"}.get(stage)
        if task_kind:
            aliases.update({task_kind, f"{task_kind}_conclude"})
        saved_stage = project_runs.c.context_json["model_stage"].as_string()
        last = _last_stage_model(conn, scenario, saved_stage.in_(sorted(aliases)))
    start = (models.index(last) + 1) % len(models) if last in models else 0
    return models[start:] + models[:start]


def approval_models(settings, scenario):
    """Classifier pool in priority order (the first routable model wins, no round robin)."""
    return list(settings.stage_routes.get(scenario, {}).get(APPROVAL_STAGE, []))


def admit_model(spec, models, admit=None, selected=()):
    for model_id in models:
        candidate = spec.model_copy(update={"llm_model_id": model_id})
        if admit is None or admit(candidate, list(selected)):
            return candidate
    return None


class ModelSettingsStore:
    def __init__(self, database):
        self.database = database
        self.lock = RLock()

    def get(self, conn=None):
        with (
            nullcontext(conn)
            if conn is not None
            else self.database.connection() as connection
        ):
            return load_settings(connection)

    @staticmethod
    def validate_directory(change, directory):
        allowed = {m.llm_model_id for m in directory.models}
        if any(
            model not in allowed
            for routes in change.stage_routes.values()
            for pool in routes.values()
            for model in pool
        ):
            raise SettingsError("model_unavailable_or_not_authorized")

    def apply(self, change, directory):
        self.validate_directory(change, directory)
        with self.lock, self.database.transaction() as conn:
            row = conn.execute(
                select(model_settings).where(model_settings.c.id == 1).with_for_update()
            ).first()
            before = load_settings(conn)
            if before.version != change.expected_version:
                raise SettingsError("settings_version_conflict", 409)
            values = dict(
                version=before.version + 1,
                stage_routes_json=change.stage_routes,
                admission_json=change.admission.model_dump(),
                agent_runtime_json=change.agent_runtime.model_dump(mode="json"),
                validated_dispatcher_version=directory.version,
                updated_at=utc_now(),
            )
            if row:
                conn.execute(
                    update(model_settings)
                    .where(model_settings.c.id == 1)
                    .values(**values)
                )
            else:
                conn.execute(insert(model_settings).values(id=1, **values))
            return load_settings(conn)
