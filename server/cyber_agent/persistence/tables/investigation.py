"""Investigation table declarations sharing one metadata instance."""

from sqlalchemy import Boolean, Column, Index, text
from sqlalchemy.dialects.mysql import (
    VARCHAR,
)

from ._shared import (
    digest,
    identifier,
    json_column,
    number,
    parent_key,
    pk,
    string,
    table,
    text_column,
    timestamp,
    unique,
)

investigation_projects = table(
    "investigation_projects",
    identifier("project_id", primary_key=True),
    string("workspace_url", 2048, nullable=True),
    json_column("prompts_json", nullable=True),
    identifier("phase", 32),
    number("runtime_version", default="0"),
    json_column("runtime_spec_json", nullable=True),
    # Per-account availability declared at DAST creation (account A / B).
    *(
        Column(
            f"account_{name}_state",
            VARCHAR(16, charset="ascii", collation="ascii_bin"),
            nullable=False,
            server_default="expected",
        )
        for name in ("a", "b")
    ),
    number("deadline_budget_seconds", nullable=True),
    timestamp("deadline_notification_claimed_at", nullable=True),
    timestamp("next_reason_at", nullable=True),
    identifier("active_goal_id", nullable=True),
    text_column("origin_description", long=True),
    number("frontier_revision", big=True, default="0"),
    number("asset_revision", big=True, default="0"),
    identifier("asset_realm", 128, nullable=True),
    number("reason_checkpoint_revision", big=True, nullable=True),
    identifier("reason_run_id", nullable=True),
    # Explicit model-failure recovery epoch: runs created after this instant
    # count against the retry budget. Written once per recovery.
    timestamp("recovery_boundary_at", nullable=True),
    # Decide Quiet Mode switch (off unless the project turns it on) and the
    # open-goal set the last successful Decide left behind (see
    # fgs.scheduler.quiet_skip).
    Column(
        "decide_quiet_mode",
        Boolean(create_constraint=False),
        nullable=False,
        server_default=text("0"),
    ),
    digest("reason_goal_fingerprint", nullable=True),
    # DAST egress pacing the gateway applies to this project: off, quiet or
    # balanced (see investigation.pacing). Passive backoff runs regardless.
    Column(
        "egress_pacing",
        VARCHAR(16, charset="ascii", collation="ascii_bin"),
        nullable=False,
        server_default=text("'off'"),
    ),
    # Whether someone answers ask_operator questions (investigation.operator_ask).
    Column(
        "operator_attended",
        Boolean(create_constraint=False),
        nullable=False,
        server_default=text("0"),
    ),
    # Per-project custom User-Agent and request headers for DAST recorded egress
    # (see investigation.request_headers).
    json_column("egress_headers_json", nullable=True),
    # Per-project feature-flag switches for roadmap capability pipelines & rollback.
    json_column("capability_flags_json", nullable=True),
    number("policy_version", default="1"),
    number("token_budget_limit", big=True, nullable=True),
    number("passive_traffic_rowid", big=True, default="0"),
    number("static_harvester_rowid", big=True, default="0"),
    *(
        number(f"next_{kind}_no", default="1")
        for kind in ("goal", "fact", "intent", "hint", "subgoal")
    ),
    unique("uk_investigation_projects_project", "project_id"),
    comment="Shared solving phase, counters, frozen prompts and reason checkpoint",
)

investigation_goals = table(
    "investigation_goals",
    pk(),
    identifier("id"),
    identifier("project_id"),
    text_column("description", long=True),
    identifier("status", 16),
    json_column("seed_facts_json"),
    identifier("achieved_via_intent_id", nullable=True),
    timestamp("achieved_at", nullable=True),
    identifier("proposed_by", 16),
    timestamp("created_at"),
    unique("uk_investigation_goals_id", "project_id", "id"),
    comment="Shared solving goals; active goal invariant enforced under project row lock",
)

investigation_subgoals = table(
    "investigation_subgoals",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("goal_id"),
    text_column("description", long=True),
    text_column("success_criteria", nullable=True),
    text_column("summary", nullable=True),
    identifier("status", 16),
    json_column("evidence_facts_json"),
    identifier("created_by_run_id", nullable=True),
    text_column("reason", nullable=True, long=True),
    json_column("revisions_json", nullable=True),
    json_column("summary_basis_json", nullable=True),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_investigation_subgoals_id", "project_id", "id"),
    comment="Auxiliary subgoals under an origin Goal; never switches active_goal_id",
)

Index(
    "idx_investigation_goals_status",
    investigation_goals.c.project_id,
    investigation_goals.c.status,
)

Index(
    "idx_investigation_subgoals_goal",
    investigation_subgoals.c.project_id,
    investigation_subgoals.c.goal_id,
    investigation_subgoals.c.status,
)

investigation_facts = table(
    "investigation_facts",
    pk(),
    identifier("id"),
    identifier("project_id"),
    text_column("claim", long=True),
    text_column("evidence", nullable=True, long=True),
    json_column("artifacts_json", nullable=True),
    timestamp("created_at"),
    timestamp("withdrawn_at", nullable=True),
    text_column("withdrawn_reason", nullable=True, long=True),
    unique("uk_investigation_facts_id", "project_id", "id"),
    comment="Shared solving facts and evidence; withdrawals retire rows from "
    "planning views without deleting history",
)

investigation_intents = table(
    "investigation_intents",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("to_fact_id", nullable=True),
    json_column("execution_json", nullable=True),
    identifier("goal_id", nullable=True),
    json_column("depends_on_json", nullable=True),
    Column("requires_browser", Boolean(create_constraint=False), nullable=True),
    identifier("browser_mode", 24, nullable=True),
    identifier("executor_role", 32, nullable=True),
    number("priority", default="0"),
    identifier("sub_goal_id", nullable=True),
    number("followup_finding_id", nullable=True, big=True),
    identifier("created_by_run_id", 256, nullable=True),
    string("title", 80, nullable=True),
    text_column("description", long=True),
    string("creator"),
    string("worker", nullable=True),
    identifier("claimed_run_id", nullable=True),
    timestamp("last_heartbeat_at", nullable=True),
    timestamp("created_at"),
    timestamp("concluded_at", nullable=True),
    unique("uk_investigation_intents_id", "project_id", "id"),
    comment="Shared solving exploration intentions",
)

Index(
    "idx_investigation_intents_frontier",
    investigation_intents.c.project_id,
    investigation_intents.c.concluded_at,
    investigation_intents.c.claimed_run_id,
)

investigation_planning_events = table(
    "investigation_planning_events",
    pk(),
    identifier("project_id"),
    number("frontier_revision", big=True),
    identifier("source_kind", 32),
    identifier("source_id", 256),
    timestamp("created_at"),
    unique("uk_investigation_planning_event", "project_id", "frontier_revision"),
    comment="已提交的规划触发事件，随业务事务写入；按版本回放 Decide 的触发来源",
)

Index(
    "idx_inv_planning_event_source",
    investigation_planning_events.c.project_id,
    investigation_planning_events.c.source_kind,
    investigation_planning_events.c.source_id,
)

investigation_tool_receipts = table(
    "investigation_tool_receipts",
    pk(),
    identifier("project_id"),
    identifier("run_id"),
    number("attempt"),
    identifier("tool_call_id"),
    identifier("tool_name"),
    identifier("payload_hash", 64),
    json_column("value_json"),
    timestamp("created_at"),
    unique("uk_investigation_tool_call", "run_id", "attempt", "tool_call_id"),
    comment="非终态工具的事务幂等回执；与业务事实/计划一起提交",
)

investigation_intent_edges = table(
    "investigation_intent_edges",
    pk(),
    identifier("intent_id"),
    identifier("project_id"),
    identifier("fact_id"),
    identifier("edge_role", 16),
    unique(
        "uk_investigation_intent_edge",
        "project_id",
        "intent_id",
        "edge_role",
        "fact_id",
    ),
    comment="Shared solving Intent source/product edges; edge_role is application-validated",
)

Index(
    "idx_investigation_intent_edges_read",
    investigation_intent_edges.c.project_id,
    investigation_intent_edges.c.intent_id,
    investigation_intent_edges.c.edge_role,
)

investigation_hints = table(
    "investigation_hints",
    pk(),
    identifier("id"),
    identifier("project_id"),
    text_column("content", long=True),
    string("creator"),
    timestamp("created_at"),
    unique("uk_investigation_hints_id", "project_id", "id"),
    comment="Shared solving user and Agent hints",
)

investigation_assets = table(
    "investigation_assets",
    pk(),
    identifier("id"),
    identifier("namespace", 64),
    identifier("realm_id", 128),
    identifier("kind", 32),
    number("identity_version", default="1"),
    digest("identity_digest"),
    json_column("identity_json"),
    string("label", 4096),
    timestamp("created_at"),
    unique("uk_inv_asset_id", "id"),
    unique(
        "uk_inv_asset_identity",
        "namespace",
        "realm_id",
        "kind",
        "identity_version",
        "identity_digest",
    ),
    comment="资产稳定身份；不保存全局验证或安全状态",
)

investigation_project_assets = table(
    "investigation_project_assets",
    pk(),
    identifier("project_id"),
    identifier("asset_id"),
    identifier("host_asset_id", nullable=True),
    identifier("root_asset_id", nullable=True),
    identifier("domain_level", 16, nullable=True),
    identifier("role", 16),
    identifier("scope_status", 16),
    timestamp("first_seen_at"),
    timestamp("last_seen_at"),
    unique("uk_inv_project_asset", "project_id", "asset_id"),
    comment="项目成员关系；发现不自动获得测试授权",
)

Index("idx_inv_asset_members", investigation_project_assets.c.asset_id)

investigation_asset_observations = table(
    "investigation_asset_observations",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("asset_id"),
    identifier("run_id", 256),
    number("attempt"),
    identifier("intent_id"),
    identifier("source_kind", 32, nullable=True),
    text_column("summary"),
    json_column("attributes_json"),
    timestamp("created_at"),
    unique("uk_inv_observation_id", "project_id", "id"),
    comment="追加式 Agent 资产声明；工具回执与数据同事务",
)

# Exclusion and risk-coverage ledgers read their own kind of row per project.
Index(
    "idx_inv_observation_source",
    investigation_asset_observations.c.project_id,
    investigation_asset_observations.c.source_kind,
    investigation_asset_observations.c.pk_id,
)

Index(
    "idx_inv_observation_asset",
    investigation_asset_observations.c.project_id,
    investigation_asset_observations.c.asset_id,
    investigation_asset_observations.c.pk_id,
)

investigation_asset_relations = table(
    "investigation_asset_relations",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("src_asset_id"),
    identifier("dst_asset_id"),
    identifier("kind", 32),
    identifier("basis", 32),
    unique(
        "uk_inv_asset_relation",
        "project_id",
        "src_asset_id",
        "dst_asset_id",
        "kind",
    ),
    comment="确定性身份关系，不证明连通性、不传播授权",
)

Index(
    "idx_inv_relation_dst",
    investigation_asset_relations.c.project_id,
    investigation_asset_relations.c.dst_asset_id,
)

investigation_intent_assets = table(
    "investigation_intent_assets",
    pk(),
    identifier("project_id"),
    identifier("intent_id"),
    identifier("asset_id"),
    identifier("role", 16),
    unique("uk_inv_intent_asset", "project_id", "intent_id", "asset_id", "role"),
    comment="工作项的计划目标和执行发现；不形成另一套调度队列",
)

investigation_fact_assets = table(
    "investigation_fact_assets",
    pk(),
    identifier("project_id"),
    identifier("fact_id"),
    identifier("asset_id"),
    unique("uk_inv_fact_asset", "project_id", "fact_id", "asset_id"),
    comment="事实涉及的项目资产，不以关联关系替代证据",
)

investigation_fact_observations = table(
    "investigation_fact_observations",
    pk(),
    identifier("project_id"),
    identifier("fact_id"),
    identifier("observation_id"),
    unique("uk_inv_fact_observation", "project_id", "fact_id", "observation_id"),
    comment="事实对原始资产观察的显式引用",
)

investigation_finding_context = table(
    "investigation_finding_context",
    parent_key("finding_id"),
    identifier("project_id"),
    identifier("goal_id"),
    json_column("details_json"),
    # Root-cause fingerprint (findings.finding_fingerprint) for indexed dedup;
    # NULL on Findings stored before it existed.
    digest("root_fingerprint", nullable=True),
    comment="Investigation 报告结构、提交时证据快照与根因指纹",
)

Index("idx_inv_finding_project", investigation_finding_context.c.project_id)
Index(
    "idx_inv_finding_fingerprint",
    investigation_finding_context.c.project_id,
    investigation_finding_context.c.root_fingerprint,
)

investigation_finding_occurrences = table(
    "investigation_finding_occurrences",
    pk(),
    identifier("project_id"),
    number("finding_id", big=True),
    identifier("goal_id"),
    identifier("intent_id"),
    identifier("run_id", 256),
    number("attempt"),
    identifier("report_ref", 64),
    digest("payload_hash"),
    json_column("payload_json"),
    timestamp("created_at"),
    unique("uk_inv_finding_occurrence", "run_id", "attempt", "report_ref"),
    comment="逐次报告来源；重复报告不覆盖原报告",
)

investigation_finding_assets = table(
    "investigation_finding_assets",
    pk(),
    identifier("project_id"),
    number("finding_id", big=True),
    identifier("asset_id"),
    unique("uk_inv_finding_asset", "project_id", "finding_id", "asset_id"),
    comment="同项目受影响资产关联",
)

investigation_finding_facts = table(
    "investigation_finding_facts",
    pk(),
    identifier("project_id"),
    number("finding_id", big=True),
    identifier("fact_id"),
    unique("uk_inv_finding_fact", "project_id", "finding_id", "fact_id"),
    comment="漏洞报告所依据的同项目事实；正文快照另存 context/occurrence",
)

investigation_finding_traffic = table(
    "investigation_finding_traffic",
    pk(),
    identifier("project_id"),
    number("finding_id", big=True),
    number("position"),
    identifier("traffic_id", 32),
    identifier("evidence_role", 16),
    string("evidence_note", 1000),
    identifier("run_id", 256),
    number("captured_at", big=True),
    string("http_method", 32),
    string("url", 2048),
    number("http_status"),
    string("content_type", 255),
    text_column("request_head"),
    digest("request_sha256"),
    number("request_bytes", big=True),
    text_column("response_head"),
    digest("response_sha256"),
    number("response_bytes", big=True),
    timestamp("created_at"),
    unique("uk_inv_finding_traffic", "project_id", "finding_id", "traffic_id"),
    comment="Finding 引用的录制流量不可变快照；正文按 SHA-256 存 Server 数据目录",
)

investigation_dast_entries = table(
    "investigation_dast_entries",
    pk(),
    identifier("project_id"),
    string("entry_url", 2048),
    identifier("entry_host", 253),
    timestamp("seeded_at", nullable=True),
    unique("uk_inv_dast_entry", "project_id"),
    comment="DAST 项目的入口与播种状态；播种完成后记录时间戳保证幂等",
)

investigation_dast_identities = table(
    "investigation_dast_identities",
    pk(),
    identifier("project_id"),
    identifier("account", 8),
    identifier("site", 512),
    identifier("published_version", 64),
    Column("http_portable", Boolean(create_constraint=False), nullable=False),
    Column("browser_portable", Boolean(create_constraint=False), nullable=False),
    timestamp("published_at"),
    unique("uk_inv_dast_identity", "project_id", "account", "site"),
    comment="DAST 操作员最近一次发布的账号身份（按项目、账号、站点记录版本引用与可移植性），不存 Cookie、令牌或基线值",
)

investigation_project_scopes = table(
    "investigation_project_scopes",
    pk(),
    identifier("project_id"),
    identifier("kind", 32),
    string("value", 253),
    identifier("source", 32),
    timestamp("created_at"),
    unique("uk_inv_project_scope", "project_id", "kind", "value"),
    comment="项目授权范围声明；domain_suffix/cidr/exclude/asset_override/scope_reason，判定为程序确定性",
)

investigation_intercept_rules = table(
    "investigation_intercept_rules",
    pk(),
    identifier("namespace", 64),
    identifier("kind", 32),
    string("value", 253),
    identifier("action", 16),
    string("note", 1024, nullable=True),
    timestamp("created_at"),
    unique("uk_inv_intercept_rule", "namespace", "kind", "value", "action"),
    comment="资产拦截规则（双闸模式）：domain_suffix/cidr × block/allow，命名空间级，写侧与派发侧双闸共用",
)


investigation_digest_versions = table(
    "investigation_digest_versions",
    pk(), digest("version_id"), identifier("project_id"), identifier("goal_id"),
    identifier("branch_key", 128), number("schema_version"),
    json_column("body_json"),
    json_column("source_manifest_json"), timestamp("created_at"),
    unique("uk_fgs_digest_version", "project_id", "version_id"),
    comment="Append-only deterministic FGS digest versions, evidence remains in original nodes",
)

investigation_digest_heads = table(
    "investigation_digest_heads",
    pk(), identifier("project_id"), identifier("goal_id"),
    identifier("branch_key", 128), digest("version_id"),
    unique("uk_fgs_digest_head", "project_id", "goal_id", "branch_key"),
    comment="Published digest pointer, updated only under the project write lock",
)

investigation_passive_signals = table(
    "investigation_passive_signals",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("asset_id", nullable=True),
    identifier("traffic_id", 32),
    identifier("signal_kind", 48),
    identifier("severity", 16),
    digest("fingerprint"),
    text_column("summary"),
    json_column("details_json"),
    timestamp("created_at"),
    unique("uk_inv_passive_signal_id", "project_id", "id"),
    unique("uk_inv_passive_signal_dedup", "project_id", "signal_kind", "fingerprint"),
    comment="零 Token 被动异常打标结果，按指纹去重并关联至资产与录制流量",
)

Index(
    "idx_inv_passive_signal_asset",
    investigation_passive_signals.c.project_id,
    investigation_passive_signals.c.asset_id,
    investigation_passive_signals.c.pk_id,
)

investigation_project_policies = table(
    "investigation_project_policies",
    pk(),
    identifier("project_id"),
    number("version"),
    json_column("policy_json"),
    digest("policy_sha256"),
    string("created_by", 128),
    timestamp("created_at"),
    unique("uk_inv_project_policy", "project_id", "version"),
    comment="版本化项目策略与授权边界约束，支持下沉至出口网关强制执行",
)

investigation_harnesses = table(
    "investigation_harnesses",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("name", 128),
    identifier("harness_kind", 32),
    number("version"),
    identifier("source_fact_id", nullable=True),
    string("script_path", 512),
    digest("script_sha256"),
    identifier("self_test_status", 16),
    json_column("self_test_json", nullable=True),
    json_column("metadata_json", nullable=True),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_inv_harness_id", "project_id", "id"),
    unique("uk_inv_harness_name_ver", "project_id", "name", "version"),
    comment="项目级共享武器架（签名/加解密/网关钩子脚本），跨 Step 只读复用并经基线自检",
)

investigation_primitives = table(
    "investigation_primitives",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("kind", 32),
    identifier("subtype", 64),
    identifier("account_slot", 16, nullable=True),
    identifier("asset_id", nullable=True),
    identifier("source_fact_id", nullable=True),
    identifier("source_traffic_id", 32, nullable=True),
    digest("fingerprint"),
    text_column("summary"),
    json_column("attributes_json"),
    json_column("verified_targets_json"),
    identifier("status", 16),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_inv_primitive_id", "project_id", "id"),
    unique("uk_inv_primitive_fp", "project_id", "kind", "subtype", "fingerprint"),
    comment="一等公民攻击原语与战利品图，常驻置热不随普通分支冷折叠",
)

Index(
    "idx_inv_primitive_kind",
    investigation_primitives.c.project_id,
    investigation_primitives.c.kind,
    investigation_primitives.c.status,
    investigation_primitives.c.pk_id,
)

investigation_hypotheses = table(
    "investigation_hypotheses",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("goal_id"),
    identifier("parent_hypothesis_id", nullable=True),
    string("title", 200),
    text_column("statement", long=True),
    identifier("status", 16),
    number("confidence", default="50"),
    json_column("asset_ids_json"),
    json_column("primitive_ids_json"),
    json_column("preconditions_json"),
    json_column("disproofs_json"),
    json_column("linked_step_ids_json"),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_inv_hypothesis_id", "project_id", "id"),
    comment="一等公民显式假设树，替代标题折叠防重并追踪反证与置信度演化",
)

Index(
    "idx_inv_hypothesis_goal",
    investigation_hypotheses.c.project_id,
    investigation_hypotheses.c.goal_id,
    investigation_hypotheses.c.status,
    investigation_hypotheses.c.pk_id,
)

investigation_oob_probes = table(
    "investigation_oob_probes",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("step_id", nullable=True),
    identifier("run_id", 256, nullable=True),
    identifier("token", 128),
    identifier("protocol", 16),
    string("note", 512, nullable=True),
    number("callback_count", default="0"),
    timestamp("first_callback_at", nullable=True),
    timestamp("last_callback_at", nullable=True),
    json_column("interactions_json"),
    timestamp("created_at"),
    unique("uk_inv_oob_token", "token"),
    unique("uk_inv_oob_probe_id", "project_id", "id"),
    comment="平台受管 OOB 带外回调探针与不可伪造回调实证记录",
)

Index(
    "idx_inv_oob_project",
    investigation_oob_probes.c.project_id,
    investigation_oob_probes.c.pk_id,
)

investigation_review_queue = table(
    "investigation_review_queue",
    pk(),
    identifier("id"),
    identifier("project_id"),
    identifier("target_kind", 32),
    identifier("target_id", 128),
    identifier("trigger_fact_id", nullable=True),
    identifier("trigger_kind", 32),
    text_column("reason"),
    identifier("status", 16),
    digest("dedup_key"),
    string("reviewer", 128, nullable=True),
    json_column("resolution_json", nullable=True),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_inv_review_queue_dedup", "project_id", "dedup_key"),
    comment="事实更正/撤回与对抗复现失败触发的幂等复核待办队列",
)

Index(
    "idx_inv_review_queue_status",
    investigation_review_queue.c.project_id,
    investigation_review_queue.c.status,
    investigation_review_queue.c.pk_id,
)

investigation_project_outcomes = table(
    "investigation_project_outcomes",
    pk(),
    identifier("project_id"),
    number("version"),
    identifier("run_status", 32),
    identifier("goal_outcome", 64),
    json_column("summary_json"),
    json_column("finding_reviews_json"),
    number("parent_version", nullable=True),
    text_column("reason", nullable=True),
    string("created_by", 128),
    timestamp("created_at"),
    unique("uk_inv_project_outcome", "project_id", "version"),
    comment="不可变项目结果版本快照（含统一结项摘要、机器复现、人工复核与复测进度）",
)

investigation_playbooks = table(
    "investigation_playbooks",
    pk(),
    identifier("id"),
    identifier("namespace", 64),
    identifier("playbook_kind", 32),
    string("tech_stack", 128),
    string("waf_type", 64, nullable=True),
    string("auth_arch", 64, nullable=True),
    string("title", 200),
    identifier("status", 24),
    json_column("provenance_json"),
    json_column("content_json"),
    json_column("shadow_eval_json", nullable=True),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_inv_playbook_id", "namespace", "id"),
    comment="经对抗复现与 Shadow 回测门禁准入的技术栈战术记忆、回归复测模板与误报反例库",
)

Index(
    "idx_inv_playbook_match",
    investigation_playbooks.c.namespace,
    investigation_playbooks.c.status,
    investigation_playbooks.c.tech_stack,
    investigation_playbooks.c.pk_id,
)
