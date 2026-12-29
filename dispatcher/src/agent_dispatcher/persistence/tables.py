from __future__ import annotations

from sqlalchemy import (
    JSON,
    BigInteger,
    Column,
    Computed,
    DateTime,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects import mysql

from agent_dispatcher.persistence.schema_comments import (
    COLUMN_COMMENTS,
    COLUMN_OVERRIDES,
    TABLE_COMMENTS,
)

metadata = MetaData()
TIMESTAMP = DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql")

agent_runs = Table(
    "agent_runs",
    metadata,
    Column(
        "pk_id",
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    Column("id", String(128), nullable=False),
    Column("namespace", String(64), nullable=False, default="default"),
    Column("client_id", String(128), nullable=False),
    Column("status", String(32), nullable=False),
    Column("spec_json", Text, nullable=False),
    Column("llm_route_json", Text),
    Column("llm_session_json", Text),
    Column("llm_session_origin", String(128)),
    Column("llm_wait_reason", String(128)),
    Column("spec_sha256", String(64), nullable=False),
    Column("runtime_kind", String(16), nullable=False),
    Column("max_attempts", Integer, nullable=False),
    Column("attempt_count", Integer, nullable=False, default=0),
    Column("next_attempt_at", TIMESTAMP),
    Column("submission_id", String(256)),
    Column("payload_sha256", String(64)),
    Column("result_json", Text),
    Column("cancel_reason", Text),
    Column("cancel_action", String(16)),
    Column("error_code", String(128)),
    Column("error_detail", Text),
    Column("created_at", TIMESTAMP, nullable=False),
    Column("updated_at", TIMESTAMP, nullable=False),
    Column("finished_at", TIMESTAMP),
    UniqueConstraint("id", name="uniq_agent_runs_id"),
)
Index(
    "idx_agent_runs_claim",
    agent_runs.c.namespace,
    agent_runs.c.runtime_kind,
    agent_runs.c.status,
    agent_runs.c.next_attempt_at,
    agent_runs.c.created_at,
)

Index("idx_agent_runs_llm_session", agent_runs.c.llm_session_origin)

agent_run_attempts = Table(
    "agent_run_attempts",
    metadata,
    Column(
        "id",
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    Column("run_id", String(128), nullable=False),
    Column("attempt", Integer, nullable=False),
    Column("status", String(32), nullable=False),
    Column("worker_replica", String(256), nullable=False),
    Column("token_hash", String(64), nullable=False),
    Column("approval_token_hash", String(64)),
    Column("tool_token_hash", String(64)),
    Column("lease_expires_at", TIMESTAMP, nullable=False),
    Column("environment_id", String(128)),
    Column("session_id", String(256)),
    Column("budget_json", Text),
    Column("control_json", Text),
    Column("browser_json", Text),
    Column("error_code", String(128)),
    Column("error_detail", Text),
    Column("created_at", TIMESTAMP, nullable=False),
    Column("started_at", TIMESTAMP),
    Column("finished_at", TIMESTAMP),
    UniqueConstraint("run_id", "attempt", name="uniq_agent_run_attempts_number"),
    UniqueConstraint(
        "approval_token_hash", name="uniq_agent_run_attempts_approval_token"
    ),
    UniqueConstraint("tool_token_hash", name="uniq_agent_run_attempts_tool_token"),
)
Index(
    "idx_agent_run_attempts_lease",
    agent_run_attempts.c.status,
    agent_run_attempts.c.lease_expires_at,
)

agent_run_events = Table(
    "agent_run_events",
    metadata,
    Column(
        "id",
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    Column("run_id", String(128), nullable=False),
    Column("attempt", Integer, nullable=False),
    Column("seq", BigInteger, nullable=False),
    Column("kind", String(32), nullable=False),
    Column("content", Text, nullable=False),
    Column("tool_name", String(256)),
    Column("model", String(256)),
    Column("agent_id", String(256)),
    Column("parent_id", String(256)),
    Column("call_id", String(256)),
    Column("turn_index", Integer),
    Column("input_tokens", BigInteger),
    Column("output_tokens", BigInteger),
    Column("cache_read_tokens", BigInteger),
    Column("cache_write_tokens", BigInteger),
    Column("is_error", Integer, nullable=False, default=0),
    Column("recorded_at", TIMESTAMP, nullable=False),
    UniqueConstraint("run_id", "attempt", "seq", name="uniq_agent_run_events_seq"),
)
Index("idx_agent_run_events_cursor", agent_run_events.c.run_id, agent_run_events.c.id)

callback_outbox = Table(
    "callback_outbox",
    metadata,
    Column(
        "pk_id",
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    Column("id", String(128), nullable=False),
    Column("run_id", String(128), nullable=False),
    Column("client_id", String(128), nullable=False),
    Column("callback_ref", String(128), nullable=False),
    Column("payload_json", Text, nullable=False),
    Column("payload_sha256", String(64), nullable=False),
    Column("status", String(16), nullable=False),
    Column("attempts", Integer, nullable=False, default=0),
    Column("next_attempt_at", TIMESTAMP, nullable=False),
    Column("last_error", Text),
    Column("created_at", TIMESTAMP, nullable=False),
    Column("delivered_at", TIMESTAMP),
    UniqueConstraint("id", name="uniq_callback_outbox_id"),
)
Index(
    "idx_callback_outbox_delivery",
    callback_outbox.c.status,
    callback_outbox.c.next_attempt_at,
    callback_outbox.c.created_at,
)

environments = Table(
    "execution_environments",
    metadata,
    Column(
        "pk_id",
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    Column("id", String(128), nullable=False),
    Column("namespace", String(64), nullable=False, default="default"),
    Column("client_id", String(128), nullable=False),
    Column("environment_key_sha256", String(64), nullable=False),
    Column("runtime_kind", String(16), nullable=False),
    Column("runtime_profile", String(128), nullable=False),
    Column("deployment_id", String(128), nullable=False),
    Column("external_id", String(256)),
    Column("state", String(32), nullable=False),
    Column("spec_sha256", String(64), nullable=False),
    Column("links_json", Text),
    Column("created_at", TIMESTAMP, nullable=False),
    Column("updated_at", TIMESTAMP, nullable=False),
    Column("last_used_at", TIMESTAMP, nullable=False),
    UniqueConstraint("id", name="uniq_execution_environments_id"),
    UniqueConstraint(
        "namespace",
        "client_id",
        "runtime_kind",
        "environment_key_sha256",
        name="uniq_execution_environments_key",
    ),
)
Index(
    "idx_execution_environments_state",
    environments.c.namespace,
    environments.c.state,
    environments.c.updated_at,
)

approval_requests = Table(
    "approval_requests",
    metadata,
    Column(
        "pk_id",
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    Column("id", String(128), nullable=False),
    Column("run_id", String(128), nullable=False),
    Column("attempt", Integer, nullable=False),
    Column("tool", String(128), nullable=False),
    Column("tool_call_id", String(256), nullable=False),
    Column("fingerprint", String(64), nullable=False),
    Column("command", Text, nullable=False),
    Column("rationale", Text),
    Column("audit_reason", Text),
    Column("status", String(16), nullable=False),
    Column("note", Text),
    Column("decided_by", String(256)),
    Column("created_at", TIMESTAMP, nullable=False),
    Column("expires_at", TIMESTAMP, nullable=False),
    Column("decided_at", TIMESTAMP),
    Column("consumed_at", TIMESTAMP),
    # Only pending rows occupy the slot (unique keys allow many NULLs), so the
    # same command may expire or be decided repeatedly within one attempt.
    Column(
        "pending_fingerprint",
        String(64),
        Computed(
            "CASE WHEN status = 'pending' THEN fingerprint ELSE NULL END",
            persisted=False,
        ),
    ),
    UniqueConstraint("id", name="uniq_approval_requests_id"),
    UniqueConstraint(
        "run_id",
        "attempt",
        "pending_fingerprint",
        name="uniq_approval_requests_pending_fingerprint",
    ),
)
Index(
    "idx_approval_requests_pending",
    approval_requests.c.status,
    approval_requests.c.expires_at,
)


def llm_id(name, length=128, *, primary_key=False, nullable=False):
    return Column(
        name,
        String(length).with_variant(
            mysql.VARCHAR(length, charset="ascii", collation="ascii_bin"), "mysql"
        ),
        primary_key=primary_key,
        nullable=nullable,
    )


def llm_number(name, *, big=False, tiny=False, default=None, primary_key=False):
    sql_type = (
        mysql.BIGINT(unsigned=True)
        if big
        else (mysql.TINYINT(unsigned=True) if tiny else mysql.INTEGER(unsigned=True))
    )
    return Column(
        name,
        (BigInteger() if big else Integer()).with_variant(sql_type, "mysql"),
        nullable=False,
        primary_key=primary_key,
        autoincrement=False,
        server_default=default,
    )


def llm_time(name, *, nullable=False):
    return Column(name, TIMESTAMP, nullable=nullable)


def llm_table(name, *columns):
    return Table(
        name,
        metadata,
        *columns,
        mysql_engine="InnoDB",
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_bin",
        mysql_row_format="DYNAMIC",
    )


llm_keys = llm_table(
    "llm_keys",
    llm_id("key_id", primary_key=True),
    Column("display_name", String(200), nullable=False),
    Column("base_url", String(2048), nullable=False),
    Column(
        "secret_ciphertext",
        LargeBinary(8192).with_variant(mysql.VARBINARY(8192), "mysql"),
        nullable=False,
    ),
    llm_id("encryption_key_id", 64),
    Column(
        "credential_fingerprint",
        String(64).with_variant(
            mysql.CHAR(64, charset="ascii", collation="ascii_bin"), "mysql"
        ),
        nullable=False,
    ),
    llm_number("credential_version", big=True, default="1"),
    llm_number("concurrency_limit"),
    llm_number("in_use", default="0"),
    llm_number("enabled", tiny=True, default="1"),
    llm_time("last_allocated_at", nullable=True),
    llm_time("created_at"),
    llm_time("updated_at"),
)

llm_models = llm_table(
    "llm_models",
    llm_id("model_id", primary_key=True),
    Column("display_name", String(200), nullable=False),
    llm_id("api", 32),
    llm_number("context_window"),
    llm_number("max_tokens"),
    llm_id("thinking", 16),
    llm_number("enabled", tiny=True, default="1"),
    llm_number("model_revision", big=True, default="1"),
    llm_time("created_at"),
    llm_time("updated_at"),
)

llm_key_models = llm_table(
    "llm_key_models",
    llm_id("key_id", primary_key=True),
    llm_id("model_id", primary_key=True),
    Column("upstream_model", String(256), nullable=False),
    llm_number("enabled", tiny=True, default="1"),
    llm_number("binding_revision", big=True, default="1"),
    llm_time("created_at"),
    llm_time("updated_at"),
)
Index(
    "idx_llm_key_models_model",
    llm_key_models.c.model_id,
    llm_key_models.c.enabled,
    llm_key_models.c.key_id,
)

llm_key_leases = llm_table(
    "llm_key_leases",
    llm_id("run_id", primary_key=True),
    llm_number("attempt", primary_key=True),
    llm_id("key_id"),
    llm_id("model_id"),
    Column("upstream_model", String(256), nullable=False),
    llm_number("binding_revision", big=True),
    llm_number("credential_version", big=True),
    llm_id("state", 16),
    llm_time("lease_expires_at"),
    llm_id("environment_id", nullable=True),
    Column("process_ref", JSON(none_as_null=True)),
    llm_time("created_at"),
    llm_time("released_at", nullable=True),
)
Index("idx_llm_leases_key_state", llm_key_leases.c.key_id, llm_key_leases.c.state)
Index(
    "idx_llm_leases_recover", llm_key_leases.c.state, llm_key_leases.c.lease_expires_at
)

llm_binding_faults = llm_table(
    "llm_binding_faults",
    llm_id("key_id", primary_key=True),
    llm_id("model_id", primary_key=True),
    llm_number("binding_revision", big=True),
    llm_number("credential_version", big=True),
    llm_id("state", 32),
    llm_number("state_revision", big=True, default="1"),
    Column("fault_json", Text, nullable=False),
    llm_id("run_id"),
    llm_number("attempt"),
    llm_time("created_at"),
    llm_time("updated_at"),
    llm_time("cleared_at", nullable=True),
)

llm_config_state = llm_table(
    "llm_config_state",
    llm_number("id", tiny=True, primary_key=True),
    llm_number("version", big=True, default="0"),
    llm_time("updated_at"),
)

for _table in metadata.tables.values():
    _table.comment = TABLE_COMMENTS[_table.name]
    for _column in _table.columns:
        _column.comment = COLUMN_OVERRIDES.get(
            (_table.name, _column.name), COLUMN_COMMENTS[_column.name]
        )
