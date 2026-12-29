"""Core table declarations sharing one metadata instance."""

from sqlalchemy import Column, Index
from sqlalchemy.dialects.mysql import TINYINT, VARCHAR

from ._shared import (
    digest,
    identifier,
    json_column,
    number,
    pk,
    string,
    table,
    text_column,
    timestamp,
    unique,
)

model_settings = table(
    "model_settings",
    Column("id", TINYINT(unsigned=True), primary_key=True, autoincrement=False),
    number("version", big=True, default="0"),
    json_column("stage_routes_json"),
    json_column("admission_json"),
    json_column("agent_runtime_json", nullable=True),
    number("validated_dispatcher_version", big=True, nullable=True),
    timestamp("updated_at"),
    comment="阶段逻辑模型选择与项目执行准入设置，不保存凭据或网关",
)

login_profiles = table(
    "login_profiles",
    pk(),
    identifier("scope", 64),
    string("company", 200),
    string("login_url", 2048),
    text_column("secret"),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_login_profile_scope", "scope"),
    comment="企业自动登录账号；账号密码 Fernet 加密，密钥在库外文件，列表 API 不返回密码",
)

project_read_endpoints = table(
    "project_read_endpoints",
    pk(),
    identifier("namespace", 64),
    string("public_url", 2048),
    timestamp("updated_at"),
    unique("uk_project_read_endpoint_namespace", "namespace"),
    comment="各业务环境自动登记的项目只读入口，不保存凭据、不决定调度归属",
)

projects = table(
    "projects",
    pk(),
    identifier("id"),
    Column(
        "namespace",
        VARCHAR(64, charset="ascii", collation="ascii_bin"),
        nullable=False,
        default="default",
    ),
    identifier("project_type", 32),
    string("title", 300),
    identifier("status", 32),
    identifier("preferred_worker", nullable=True),
    timestamp("queued_at", nullable=True),
    timestamp("started_at", nullable=True),
    number("execution_seconds", big=True, default="0"),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_projects_id", "id"),
    comment="One Project is one scenario execution",
)

Index(
    "idx_projects_frontier",
    projects.c.namespace,
    projects.c.project_type,
    projects.c.status,
    projects.c.created_at,
)


project_runs = table(
    "project_runs",
    pk(),
    identifier("run_id", 256),
    identifier("project_id"),
    identifier("scenario", 32),
    string("work_ref", 512, nullable=True),
    identifier("task_kind", 32),
    identifier("worker_profile"),
    identifier("status", 32),
    json_column("spec_json"),
    digest("spec_sha256"),
    # Copies of two immutable RunSpec values: state reads must not load spec_json.
    identifier("llm_model_id", nullable=True),
    identifier("browser_access", 16, nullable=True),
    json_column("context_json"),
    identifier("submission_id", 256, nullable=True),
    digest("payload_hash", nullable=True),
    json_column("result_json", nullable=True),
    identifier("environment_id", nullable=True),
    number("event_count", default="0"),
    text_column("error_detail", nullable=True),
    timestamp("created_at"),
    timestamp("updated_at"),
    timestamp("finished_at", nullable=True),
    unique("uk_project_runs_id", "run_id"),
    comment="Immutable business RunSpec and Dispatcher mapping; no attempt leases or raw events",
)

Index(
    "idx_project_runs_frontier",
    project_runs.c.project_id,
    project_runs.c.status,
    project_runs.c.created_at,
)

Index("idx_project_runs_recovery", project_runs.c.status, project_runs.c.updated_at)

# Model rotation pages recent Runs per scenario without scanning or sorting history.
Index(
    "idx_project_runs_rotation",
    project_runs.c.scenario,
    project_runs.c.created_at,
    project_runs.c.pk_id,
)
