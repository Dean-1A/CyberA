-- Generated from cyber_agent.persistence.tables; MySQL 5.7.8+.

-- Fresh database bootstrap only. Do not apply this file to a database that already has data.

SET NAMES utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE model_settings (
	id TINYINT UNSIGNED NOT NULL COMMENT '设置单例，固定为 1',
	version BIGINT UNSIGNED NOT NULL COMMENT '设置乐观并发修订号，每次成功保存加一' DEFAULT '0',
	stage_routes_json JSON NOT NULL COMMENT '场景到阶段到逻辑模型 ID 的映射，不存网关或凭据',
	admission_json JSON NOT NULL COMMENT '运行项目、每项目执行与全局 Run 上限，靶场槽位独立',
	agent_runtime_json JSON COMMENT 'Agent 单次预算及持续规划配置；null 表示旧配置',
	validated_dispatcher_version BIGINT UNSIGNED COMMENT '保存时已校验的 Dispatcher 目录版本，仅作记录',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='阶段逻辑模型选择与项目执行准入设置，不保存凭据或网关';

CREATE TABLE login_profiles (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	scope VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '登录账号 scope 标识，小写字母数字与连字符',
	company VARCHAR(200) NOT NULL COMMENT '企业名称，供 Agent 判断官方入口',
	login_url VARCHAR(2048) NOT NULL COMMENT '登录页地址，可选备注',
	secret TEXT NOT NULL COMMENT 'Fernet 加密的 username/password/company JSON，密钥在数据库外文件',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_login_profile_scope UNIQUE (scope)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='企业自动登录账号；账号密码 Fernet 加密，密钥在库外文件，列表 API 不返回密码';

CREATE TABLE project_read_endpoints (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定业务环境归属；后台调度与写操作不可跨环境',
	public_url VARCHAR(2048) NOT NULL COMMENT '环境的 HTTP(S) 项目读取入口，不含凭据',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_project_read_endpoint_namespace UNIQUE (namespace)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='各业务环境自动登记的项目只读入口，不保存凭据、不决定调度归属';

CREATE TABLE projects (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目全局业务标识',
	namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定业务环境归属；后台调度与写操作不可跨环境',
	project_type VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目场景类型：dast',
	title VARCHAR(300) NOT NULL COMMENT '展示标题',
	status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	preferred_worker VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '项目优先使用的 Worker 配置名称',
	queued_at DATETIME(6) COMMENT '本次进入项目等待队列的时间；恢复时重新入队',
	started_at DATETIME(6) COMMENT '当前执行计时区间的起点；等待和暂停时为空',
	execution_seconds BIGINT UNSIGNED NOT NULL COMMENT '已结束执行区间的累计秒数，不含排队和暂停' DEFAULT '0',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_projects_id UNIQUE (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='One Project is one scenario execution';

CREATE INDEX idx_projects_frontier ON projects (namespace, project_type, status, created_at);

CREATE TABLE project_runs (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	run_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行任务的全局业务标识',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	scenario VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行任务所属场景',
	work_ref VARCHAR(512) COMMENT '场景内工作项或 Intent 的引用标识',
	task_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行阶段类型，如 bootstrap、explore、reason',
	worker_profile VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT 'Dispatcher Worker 配置名称',
	status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	spec_json JSON NOT NULL COMMENT '提交到 Dispatcher 的不可变 RunSpec',
	spec_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '规范化 RunSpec 的 SHA-256 摘要',
	llm_model_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'RunSpec.llm_model_id 的副本，状态查询读它而不加载 spec_json；空表示未指定或旧记录未回填',
	browser_access VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'RunSpec.execution.browser_access 的副本：none/project；空表示未指定',
	context_json JSON NOT NULL COMMENT '冻结 Goal、settings_version、reason_input_revision 及分支执行布局',
	submission_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin COMMENT '结果提交的幂等标识',
	payload_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin COMMENT '结果提交内容摘要，用于校验重复提交',
	result_json JSON COMMENT '已提交的结构化执行结果',
	environment_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'Dispatcher 执行环境标识',
	event_count INTEGER UNSIGNED NOT NULL COMMENT '已同步的执行事件数量' DEFAULT '0',
	error_detail TEXT COMMENT '最近一次失败的详细原因',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	finished_at DATETIME(6) COMMENT '执行结束时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_project_runs_id UNIQUE (run_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Immutable business RunSpec and Dispatcher mapping; no attempt leases or raw events';

CREATE INDEX idx_project_runs_frontier ON project_runs (project_id, status, created_at);

CREATE INDEX idx_project_runs_recovery ON project_runs (status, updated_at);

CREATE INDEX idx_project_runs_rotation ON project_runs (scenario, created_at, pk_id);

CREATE TABLE investigation_projects (
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	workspace_url VARCHAR(2048) COMMENT '场景工作区下载地址',
	prompts_json JSON COMMENT '项目创建时冻结的阶段提示词',
	phase VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '共享解题当前业务阶段',
	runtime_version INTEGER UNSIGNED NOT NULL COMMENT 'Investigation 执行协议版本' DEFAULT '0',
	runtime_spec_json JSON COMMENT '项目固定的完整 RuntimeSpec；旧空值只可从一致历史确定，不随全局默认切换',
	account_a_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '测试账号 A 状态：expected 创建时声明提供，可申请登录；none 创建时声明不提供，从不申请登录' DEFAULT 'expected',
	account_b_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '测试账号 B 状态：expected 创建时声明提供，可申请登录；none 创建时声明不提供，从不申请登录' DEFAULT 'expected',
	deadline_budget_seconds INTEGER UNSIGNED COMMENT '项目时间耗尽时生效的累计执行预算（秒）',
	deadline_notification_claimed_at DATETIME(6) COMMENT '时间耗尽通知的持久认领时间；重启后不重复发送',
	next_reason_at DATETIME(6) COMMENT '下次允许 Decide 调度的 UTC 时间，用于事件去抖与故障退避',
	active_goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '当前活动目标编号',
	origin_description LONGTEXT NOT NULL COMMENT '任务起点与初始工作区说明',
	frontier_revision BIGINT UNSIGNED NOT NULL COMMENT '新事实、Hint、Intent 完结等输入事件的递增版本' DEFAULT '0',
	asset_revision BIGINT UNSIGNED NOT NULL COMMENT '项目资产与报告变化版本；不自动唤醒规划' DEFAULT '0',
	asset_realm VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '共享资产桶标识，项目创建时写入',
	reason_checkpoint_revision BIGINT UNSIGNED COMMENT 'Reason 实际读取并成功消费的输入版本',
	reason_run_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '当前 Reason 的精确 Run 拥有者',
	recovery_boundary_at DATETIME(6) COMMENT '模型故障显式恢复时间，UTC；此后创建的 Run 才计入重试预算',
	decide_quiet_mode BOOL NOT NULL COMMENT 'Decide 静默模式开关，仅对有 quiet_decide 能力的项目生效：Execute 在跑且开放目标集合未变时不派事件唤醒的 Decide；Hint、新 Finding、模型恢复与新候选提交仍立即唤醒' DEFAULT 0,
	reason_goal_fingerprint CHAR(64) CHARACTER SET ascii COLLATE ascii_bin COMMENT '最近一次成功 Decide 结束时开放目标集合（活动 Goal 与其开放 SubGoal）的 SHA-256 指纹',
	egress_pacing VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT 'DAST 出口主动限速档位：off 全速（仅遇 429/WAF 时被动退避）、quiet 或 balanced' DEFAULT 'off',
	operator_attended BOOL NOT NULL COMMENT '是否有人值守，仅对有 operator_questions 能力的项目生效：1 时 Execute 可用 ask_operator 向操作员索取 OTP 或决策，0 时不暴露该工具' DEFAULT 0,
	egress_headers_json JSON COMMENT 'DAST 项目级自定义 User-Agent 与请求头配置 JSON，仅对有 recorded_egress 能力的项目生效',
	capability_flags_json JSON COMMENT '项目级能力管道特性开关 JSON，支持按阶段瞬时灰度与回退',
	policy_version INTEGER UNSIGNED NOT NULL COMMENT '当前生效的项目策略修订版本号' DEFAULT '1',
	token_budget_limit BIGINT UNSIGNED COMMENT '项目 Token 消耗硬上限；为空表示不设硬上限',
	passive_traffic_rowid BIGINT UNSIGNED NOT NULL COMMENT '被动流量摄取管道已处理的网关 SQLite 最大 rowid 水位' DEFAULT '0',
	static_harvester_rowid BIGINT UNSIGNED NOT NULL COMMENT '流量静态工件收割管道已处理的网关 SQLite 最大 rowid 水位' DEFAULT '0',
	next_goal_no INTEGER UNSIGNED NOT NULL COMMENT '下一个 Goal 编号的递增序号' DEFAULT '1',
	next_fact_no INTEGER UNSIGNED NOT NULL COMMENT '下一个 Fact 编号的递增序号' DEFAULT '1',
	next_intent_no INTEGER UNSIGNED NOT NULL COMMENT '下一个 Intent 编号的递增序号' DEFAULT '1',
	next_hint_no INTEGER UNSIGNED NOT NULL COMMENT '下一个 Hint 编号的递增序号' DEFAULT '1',
	next_subgoal_no INTEGER UNSIGNED NOT NULL COMMENT '下一个 SubGoal 编号的递增序号' DEFAULT '1',
	PRIMARY KEY (project_id),
	CONSTRAINT uniq_investigation_projects_project UNIQUE (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Shared solving phase, counters, frozen prompts and reason checkpoint';

CREATE TABLE investigation_goals (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内目标编号，如 g001',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	description LONGTEXT NOT NULL COMMENT '目标描述与达成条件',
	status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	seed_facts_json JSON NOT NULL COMMENT '目标建立时引用的起始 Fact 编号列表',
	achieved_via_intent_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '达成目标的 Intent 编号',
	achieved_at DATETIME(6) COMMENT '目标达成时间，UTC',
	proposed_by VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '目标提出者类别',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_goals_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Shared solving goals; active goal invariant enforced under project row lock';

CREATE INDEX idx_investigation_goals_status ON investigation_goals (project_id, status);

CREATE TABLE investigation_subgoals (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '自增主键',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内目标编号',
	description LONGTEXT NOT NULL COMMENT '业务内容描述',
	success_criteria TEXT COMMENT 'SubGoal 可核验的收口条件；旧记录为空',
	summary TEXT COMMENT 'SubGoal 当前判断或收口结论',
	status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	evidence_facts_json JSON NOT NULL COMMENT '证明 SubGoal 完成所引用的 Fact 编号列表',
	created_by_run_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '创建该记录的 Decide Run',
	reason LONGTEXT COMMENT '建立图关系的理由',
	revisions_json JSON COMMENT 'SubGoal 范围修订历史：每项记录被替换的旧值、原因、修订 Run 与时间；空表示未修订',
	summary_basis_json JSON COMMENT '摘要依据清单、源指纹、确认 Run 与时间',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_subgoals_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Auxiliary subgoals under an origin Goal; never switches active_goal_id';

CREATE INDEX idx_investigation_subgoals_goal ON investigation_subgoals (project_id, goal_id, status);

CREATE TABLE investigation_facts (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内事实编号，如 f001',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	claim LONGTEXT NOT NULL COMMENT '已确认的事实陈述',
	evidence LONGTEXT COMMENT '支持事实的证据内容',
	artifacts_json JSON COMMENT '该事实落盘工件的绝对路径清单，跨会话可读',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	withdrawn_at DATETIME(6) COMMENT 'Fact 退役时间；非空表示已移出当前规划证据，行保留',
	withdrawn_reason LONGTEXT COMMENT 'Fact 退役原因，指向否定或取代它的新证据',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_facts_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Shared solving facts and evidence; withdrawals retire rows from planning views without deleting history';

CREATE TABLE investigation_intents (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内探索意图编号，如 i001',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	to_fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'Intent 产出的 Fact 编号；未收口时为空',
	execution_json JSON COMMENT 'Intent 检查点、上一执行/收口及待重新规划状态',
	goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '项目内目标编号',
	depends_on_json JSON COMMENT '领取前必须正常收口的前序 Step id；空表示可立即领取，不是证据边',
	requires_browser BOOL COMMENT 'Step 是否需要项目共享浏览器；NULL 为未分类旧记录，共享模式下保守串行',
	browser_mode VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'Step 浏览器模式：shared_project、isolated_context 或 none',
	executor_role VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'Tier-1 专职执行器角色：recon_unpacker/authz_logic/injection_protocol/chain_exploiter/skeptic_verifier/general',
	priority INTEGER UNSIGNED NOT NULL COMMENT 'Step 领取优先级，越大越先被 Execute 领取' DEFAULT '0',
	sub_goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'Step 所属辅助 SubGoal；未绑定时为空',
	followup_finding_id BIGINT UNSIGNED COMMENT '此 Step 补测的本目标原始 Finding；普通 Step 为空',
	created_by_run_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin COMMENT '创建该记录的 Decide Run',
	title VARCHAR(80) COMMENT 'Step 一句话方向，用于概览、去重与重复方向提示；旧记录为空',
	description LONGTEXT NOT NULL COMMENT '探索任务描述与预期产出',
	creator VARCHAR(128) NOT NULL COMMENT '内容创建者标识',
	worker VARCHAR(128) COMMENT '认领 Intent 的 Worker 标识',
	claimed_run_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT 'Intent 执行或收口的精确 Run 拥有者',
	last_heartbeat_at DATETIME(6) COMMENT 'Intent 最近心跳时间，UTC',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	concluded_at DATETIME(6) COMMENT 'Intent 收口时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_intents_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Shared solving exploration intentions';

CREATE INDEX idx_investigation_intents_frontier ON investigation_intents (project_id, concluded_at, claimed_run_id);

CREATE TABLE investigation_planning_events (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	frontier_revision BIGINT UNSIGNED NOT NULL COMMENT '新事实、Hint、Intent 完结等输入事件的递增版本',
	source_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '触发规划的对象类型：fact、hint、step、goal 或 origin',
	source_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '触发规划的对象编号；origin 表示任务首次启动',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_planning_event UNIQUE (project_id, frontier_revision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='已提交的规划触发事件，随业务事务写入；按版本回放 Decide 的触发来源';

CREATE INDEX idx_inv_planning_event_source ON investigation_planning_events (project_id, source_kind, source_id);

CREATE TABLE investigation_tool_receipts (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	run_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行任务的全局业务标识',
	attempt INTEGER UNSIGNED NOT NULL COMMENT 'Dispatcher 执行尝试编号',
	tool_call_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '本次模型工具调用幂等标识',
	tool_name VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '冻结允许的非终态工具名称',
	payload_hash VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '结果提交内容摘要，用于校验重复提交',
	value_json JSON NOT NULL COMMENT '已提交的非终态工具返回值',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_tool_call UNIQUE (run_id, attempt, tool_call_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='非终态工具的事务幂等回执；与业务事实/计划一起提交';

CREATE TABLE investigation_intent_edges (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	intent_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Intent 编号',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Fact 编号',
	edge_role VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT 'Intent 与 Fact 的关系角色：来源或产出',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_intent_edge UNIQUE (project_id, intent_id, edge_role, fact_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Shared solving Intent source/product edges; edge_role is application-validated';

CREATE INDEX idx_investigation_intent_edges_read ON investigation_intent_edges (project_id, intent_id, edge_role);

CREATE TABLE investigation_hints (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内提示编号，如 h001',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	content LONGTEXT NOT NULL COMMENT '提示正文',
	creator VARCHAR(128) NOT NULL COMMENT '内容创建者标识',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_investigation_hints_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Shared solving user and Agent hints';

CREATE TABLE investigation_assets (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定资产业务标识，不是数值代理主键',
	namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定业务环境归属；后台调度与写操作不可跨环境',
	realm_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '服务端绑定的项目执行环境身份，隔离同地址不同目标',
	kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '资产类型：domain、ip、service、web_origin 或 endpoint',
	identity_version INTEGER UNSIGNED NOT NULL COMMENT '规范身份算法版本' DEFAULT '1',
	identity_digest CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '规范身份摘要，命中后仍核对完整身份',
	identity_json JSON NOT NULL COMMENT '不包含凭据的规范资产身份',
	label VARCHAR(4096) NOT NULL COMMENT '资产规范身份的展示标识',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_asset_id UNIQUE (id),
	CONSTRAINT uniq_inv_asset_identity UNIQUE (namespace, realm_id, kind, identity_version, identity_digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='资产稳定身份；不保存全局验证或安全状态';

CREATE TABLE investigation_project_assets (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定资产身份标识',
	host_asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '身份对应的域名或 IP，保持项目归属',
	root_asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '显式声明的根域分组，不推断所有权或授权',
	domain_level VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin COMMENT '显式域名层级 root/subdomain；未声明时为空',
	`role` VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '资产在项目或业务关联中的来源角色',
	scope_status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '授权范围判定，发现和身份派生默认 unknown',
	first_seen_at DATETIME(6) NOT NULL COMMENT '首次登记时间，UTC',
	last_seen_at DATETIME(6) NOT NULL COMMENT '最近登记时间，UTC，不等于最近验证时间',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_project_asset UNIQUE (project_id, asset_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='项目成员关系；发现不自动获得测试授权';

CREATE INDEX idx_inv_asset_members ON investigation_project_assets (asset_id);

CREATE TABLE investigation_asset_observations (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '追加式观察的业务标识',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定资产身份标识',
	run_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行任务的全局业务标识',
	attempt INTEGER UNSIGNED NOT NULL COMMENT 'Dispatcher 执行尝试编号',
	intent_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Intent 编号',
	source_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin COMMENT '观察来源：agent_reported、material_surface、agent_exclusion、agent_dimension_outcome、dns_probe、project_import；与 attributes_json.source_kind 相同，供按来源索引筛选',
	summary TEXT NOT NULL COMMENT 'Agent 观察声明摘要，不等于已验证结论',
	attributes_json JSON NOT NULL COMMENT '不含凭据值的类型化资产观察属性',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_observation_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='追加式 Agent 资产声明；工具回执与数据同事务';

CREATE INDEX idx_inv_observation_asset ON investigation_asset_observations (project_id, asset_id, pk_id);

CREATE INDEX idx_inv_observation_source ON investigation_asset_observations (project_id, source_kind, pk_id);

CREATE TABLE investigation_asset_relations (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定资产关系业务标识',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	src_asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '关系源资产身份',
	dst_asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '关系目标资产身份',
	kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '资产关系类型：EXPOSES、HAS_ORIGIN、HAS_ENDPOINT 或 SUBDOMAIN_OF',
	basis VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '关系产生依据；identity_v1 表示身份派生而非实测连通',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_asset_relation UNIQUE (project_id, src_asset_id, dst_asset_id, kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='确定性身份关系，不证明连通性、不传播授权';

CREATE INDEX idx_inv_relation_dst ON investigation_asset_relations (project_id, dst_asset_id);

CREATE TABLE investigation_intent_assets (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	intent_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Intent 编号',
	asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定资产身份标识',
	`role` VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '资产在项目或业务关联中的来源角色',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_intent_asset UNIQUE (project_id, intent_id, asset_id, `role`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='工作项的计划目标和执行发现；不形成另一套调度队列';

CREATE TABLE investigation_fact_assets (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Fact 编号',
	asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定资产身份标识',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_fact_asset UNIQUE (project_id, fact_id, asset_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='事实涉及的项目资产，不以关联关系替代证据';

CREATE TABLE investigation_fact_observations (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Fact 编号',
	observation_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '当前项目的追加式资产观察标识',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_fact_observation UNIQUE (project_id, fact_id, observation_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='事实对原始资产观察的显式引用';

CREATE TABLE investigation_finding_context (
	finding_id BIGINT UNSIGNED NOT NULL COMMENT '关联安全报告的主键',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内目标编号',
	details_json JSON NOT NULL COMMENT '场景结构化详情',
	root_fingerprint CHAR(64) CHARACTER SET ascii COLLATE ascii_bin COMMENT '根因指纹：漏洞类型 + 关联资产（无资产时为折叠后的位置）的 SHA-256，用于 Finding 查重；早期记录为空',
	PRIMARY KEY (finding_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Investigation 报告结构、提交时证据快照与根因指纹';

CREATE INDEX idx_inv_finding_fingerprint ON investigation_finding_context (project_id, root_fingerprint);

CREATE INDEX idx_inv_finding_project ON investigation_finding_context (project_id);

CREATE TABLE investigation_finding_occurrences (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	finding_id BIGINT UNSIGNED NOT NULL COMMENT '关联安全报告的主键',
	goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内目标编号',
	intent_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Intent 编号',
	run_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行任务的全局业务标识',
	attempt INTEGER UNSIGNED NOT NULL COMMENT 'Dispatcher 执行尝试编号',
	report_ref VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '同 Run/attempt 的报告幂等引用',
	payload_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '结果提交内容摘要，用于校验重复提交',
	payload_json JSON NOT NULL COMMENT '经过场景模型校验的提交载荷',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_finding_occurrence UNIQUE (run_id, attempt, report_ref)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='逐次报告来源；重复报告不覆盖原报告';

CREATE TABLE investigation_finding_assets (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	finding_id BIGINT UNSIGNED NOT NULL COMMENT '关联安全报告的主键',
	asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定资产身份标识',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_finding_asset UNIQUE (project_id, finding_id, asset_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='同项目受影响资产关联';

CREATE TABLE investigation_finding_facts (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	finding_id BIGINT UNSIGNED NOT NULL COMMENT '关联安全报告的主键',
	fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内 Fact 编号',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_finding_fact UNIQUE (project_id, finding_id, fact_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='漏洞报告所依据的同项目事实；正文快照另存 context/occurrence';

CREATE TABLE investigation_finding_traffic (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	finding_id BIGINT UNSIGNED NOT NULL COMMENT '关联安全报告的主键',
	position INTEGER UNSIGNED NOT NULL COMMENT '证据在所属 Finding 中的展示与导出顺序，从 1 开始',
	traffic_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '录制网关中的原始流量编号',
	evidence_role VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '流量证据角色：baseline/proof/verification/supporting',
	evidence_note VARCHAR(1000) NOT NULL COMMENT 'Agent 对该条流量证据的说明',
	run_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行任务的全局业务标识',
	captured_at BIGINT UNSIGNED NOT NULL COMMENT '原始流量的录制时间（Unix 秒）',
	http_method VARCHAR(32) NOT NULL COMMENT 'HTTP 请求方法',
	url VARCHAR(2048) NOT NULL COMMENT '完整请求 URL',
	http_status INTEGER UNSIGNED NOT NULL COMMENT 'HTTP 响应状态码；无响应时为 0',
	content_type VARCHAR(255) NOT NULL COMMENT '响应 Content-Type',
	request_head TEXT NOT NULL COMMENT '请求行与请求头原文',
	request_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '请求正文 SHA-256，正文文件按此命名',
	request_bytes BIGINT UNSIGNED NOT NULL COMMENT '请求正文字节数',
	response_head TEXT NOT NULL COMMENT '状态行与响应头原文',
	response_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '响应正文 SHA-256，正文文件按此命名',
	response_bytes BIGINT UNSIGNED NOT NULL COMMENT '响应正文字节数',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_finding_traffic UNIQUE (project_id, finding_id, traffic_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Finding 引用的录制流量不可变快照；正文按 SHA-256 存 Server 数据目录';

CREATE TABLE investigation_dast_entries (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	entry_url VARCHAR(2048) NOT NULL COMMENT 'DAST 项目授权入口 URL',
	entry_host VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '入口 host 的归一值',
	seeded_at DATETIME(6) COMMENT '播种完成时间；空表示待播种',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_dast_entry UNIQUE (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='DAST 项目的入口与播种状态；播种完成后记录时间戳保证幂等';

CREATE TABLE investigation_dast_identities (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	account VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目账号：A 或 B',
	site VARCHAR(512) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '站点 origin，如 https://app.example.com',
	published_version VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目浏览器服务发布的身份版本引用，只用于选择身份，不是凭据',
	http_portable BOOL NOT NULL COMMENT '该身份能否不经浏览器直接用于 HTTP 重放',
	browser_portable BOOL NOT NULL COMMENT '该身份能否复制到隔离浏览器；否则只能接续原活页面',
	published_at DATETIME(6) NOT NULL COMMENT '操作员发布该身份的时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_dast_identity UNIQUE (project_id, account, site)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='DAST 操作员最近一次发布的账号身份（按项目、账号、站点记录版本引用与可移植性），不存 Cookie、令牌或基线值';

CREATE TABLE investigation_project_scopes (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '有界领域对象类型',
	value VARCHAR(253) NOT NULL COMMENT '素材值；credential 存 Fernet 密文',
	source VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '范围声明来源：user/auto/agent_approved',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_project_scope UNIQUE (project_id, kind, value)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='项目授权范围声明；domain_suffix/cidr/exclude/asset_override/scope_reason，判定为程序确定性';

CREATE TABLE investigation_intercept_rules (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定业务环境归属；后台调度与写操作不可跨环境',
	kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '有界领域对象类型',
	value VARCHAR(253) NOT NULL COMMENT '素材值；credential 存 Fernet 密文',
	action VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '拦截规则动作：block 拒绝 / allow 放行（allow 覆盖 block）',
	note VARCHAR(1024) COMMENT '拦截规则的运维备注，不参与匹配',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_intercept_rule UNIQUE (namespace, kind, value, action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='资产拦截规则（双闸模式）：domain_suffix/cidr × block/allow，命名空间级，写侧与派发侧双闸共用';

CREATE TABLE investigation_digest_versions (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	version_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '摘要版本标识：项目、目标、分支、格式版本与来源清单的 SHA256 指纹',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内目标编号',
	branch_key VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '派生摘要分支标识，不是证据边',
	schema_version INTEGER UNSIGNED NOT NULL COMMENT '派生视图格式版本',
	body_json JSON NOT NULL COMMENT '不可变版本摘要正文',
	source_manifest_json JSON NOT NULL COMMENT '生成时来源清单与最小片段',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_fgs_digest_version UNIQUE (project_id, version_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Append-only deterministic FGS digest versions, evidence remains in original nodes';

CREATE TABLE investigation_digest_heads (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内目标编号',
	branch_key VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '派生摘要分支标识，不是证据边',
	version_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '当前发布摘要版本标识',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_fgs_digest_head UNIQUE (project_id, goal_id, branch_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Published digest pointer, updated only under the project write lock';

CREATE TABLE investigation_passive_signals (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '被动异常信号业务编号',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '稳定资产身份标识',
	traffic_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '录制网关中的原始流量编号',
	signal_kind VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '被动异常打标类型：hardcoded_secret/stack_trace/graphql_introspection/permissive_cors/reflection/version_fingerprint/sensitive_comment',
	severity VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '风险严重程度',
	fingerprint CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '去重与索引使用的规范内容 SHA-256 指纹',
	summary TEXT NOT NULL COMMENT '被动异常线索摘要',
	details_json JSON NOT NULL COMMENT '场景结构化详情',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_passive_signal_id UNIQUE (project_id, id),
	CONSTRAINT uniq_inv_passive_signal_dedup UNIQUE (project_id, signal_kind, fingerprint)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='零 Token 被动异常打标结果，按指纹去重并关联至资产与录制流量';

CREATE INDEX idx_inv_passive_signal_asset ON investigation_passive_signals (project_id, asset_id, pk_id);

CREATE TABLE investigation_project_policies (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	version INTEGER UNSIGNED NOT NULL COMMENT '项目策略单调递增版本号',
	policy_json JSON NOT NULL COMMENT '版本化项目策略全文（授权范围、禁用路径、限速、账号写保护、证据门槛与交付规则）',
	policy_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '规范化项目策略 JSON 的 SHA-256 摘要',
	created_by VARCHAR(128) NOT NULL COMMENT '创建或提交该记录的主体标识',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_project_policy UNIQUE (project_id, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='版本化项目策略与授权边界约束，支持下沉至出口网关强制执行';

CREATE TABLE investigation_harnesses (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目共享武器架条目业务编号',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	name VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内可复用对象的稳定名称',
	harness_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目共享武器架工具类型：signing/codec/gateway_hook/helper',
	version INTEGER UNSIGNED NOT NULL COMMENT '共享武器架脚本版本号',
	source_fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '产出或支撑该对象的来源 Fact 编号',
	script_path VARCHAR(512) NOT NULL COMMENT '受管工作区内的脚本相对路径',
	script_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '脚本正文的 SHA-256 摘要，防篡改校验',
	self_test_status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '基线自检状态：pending/passed/failed',
	self_test_json JSON COMMENT '基线自检断言结果与详情',
	metadata_json JSON COMMENT '扩展结构化元数据 JSON',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_harness_id UNIQUE (project_id, id),
	CONSTRAINT uniq_inv_harness_name_ver UNIQUE (project_id, name, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='项目级共享武器架（签名/加解密/网关钩子脚本），跨 Step 只读复用并经基线自检';

CREATE TABLE investigation_primitives (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内攻击原语编号，如 p001',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '有界领域对象类型',
	subtype VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '有类型实体的细分子类标识',
	account_slot VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin COMMENT '关联身份槽位：anon、A 或 B',
	asset_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '稳定资产身份标识',
	source_fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '产出或支撑该对象的来源 Fact 编号',
	source_traffic_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin COMMENT '来源录制流量编号',
	fingerprint CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '去重与索引使用的规范内容 SHA-256 指纹',
	summary TEXT NOT NULL COMMENT '攻击原语摘要（已脱敏）',
	attributes_json JSON NOT NULL COMMENT '不含凭据值的类型化资产观察属性',
	verified_targets_json JSON NOT NULL COMMENT '该原语已验证生效的目标资产/接口标识集合',
	status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_primitive_id UNIQUE (project_id, id),
	CONSTRAINT uniq_inv_primitive_fp UNIQUE (project_id, kind, subtype, fingerprint)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='一等公民攻击原语与战利品图，常驻置热不随普通分支冷折叠';

CREATE INDEX idx_inv_primitive_kind ON investigation_primitives (project_id, kind, status, pk_id);

CREATE TABLE investigation_hypotheses (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内安全假设编号，如 hyp001',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	goal_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内目标编号',
	parent_hypothesis_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '父级安全假设编号，用于构建假设树',
	title VARCHAR(200) NOT NULL COMMENT '展示标题',
	statement LONGTEXT NOT NULL COMMENT '待验证的安全假设完整陈述',
	status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	confidence INTEGER UNSIGNED NOT NULL COMMENT '假设当前置信度（0-100）' DEFAULT '50',
	asset_ids_json JSON NOT NULL COMMENT '关联目标资产编号列表',
	primitive_ids_json JSON NOT NULL COMMENT '关联攻击原语编号列表',
	preconditions_json JSON NOT NULL COMMENT '假设成立所需的前置条件清单',
	disproofs_json JSON NOT NULL COMMENT '已尝试的反证手段与结果记录',
	linked_step_ids_json JSON NOT NULL COMMENT '验证该假设的 Step 编号列表',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_hypothesis_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='一等公民显式假设树，替代标题折叠防重并追踪反证与置信度演化';

CREATE INDEX idx_inv_hypothesis_goal ON investigation_hypotheses (project_id, goal_id, status, pk_id);

CREATE TABLE investigation_oob_probes (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内带外回调探针编号',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	step_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '关联探索 Step 编号',
	run_id VARCHAR(256) CHARACTER SET ascii COLLATE ascii_bin COMMENT '执行任务的全局业务标识',
	token VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '不可预测的带外回调关联令牌',
	protocol VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '带外回调协议类型：http/dns/smtp',
	note VARCHAR(512) COMMENT '探针用途说明，不含目标明文凭据',
	callback_count INTEGER UNSIGNED NOT NULL COMMENT '已收到的带外回调总次数' DEFAULT '0',
	first_callback_at DATETIME(6) COMMENT '首次收到带外回调的时间，UTC',
	last_callback_at DATETIME(6) COMMENT '最近一次收到带外回调的时间，UTC',
	interactions_json JSON NOT NULL COMMENT '已收到的带外回调交互明细列表',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_oob_token UNIQUE (token),
	CONSTRAINT uniq_inv_oob_probe_id UNIQUE (project_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='平台受管 OOB 带外回调探针与不可伪造回调实证记录';

CREATE INDEX idx_inv_oob_project ON investigation_oob_probes (project_id, pk_id);

CREATE TABLE investigation_review_queue (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '项目内复核待办项编号',
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	target_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '待复核对象类别：finding/claim/subgoal/outcome',
	target_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '待复核对象业务编号',
	trigger_fact_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '触发依赖反查的更正或撤回 Fact 编号',
	trigger_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '触发复核的事件类型：fact_withdrawn/fact_corrected/skeptic_rejected/manual_flag',
	reason TEXT NOT NULL COMMENT '进入复核队列的依据变化原因',
	status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	dedup_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '复核队列幂等去重键 SHA-256',
	reviewer VARCHAR(128) COMMENT '处理该复核项的复核人标识',
	resolution_json JSON COMMENT '复核结论与处理明细 JSON',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_review_queue_dedup UNIQUE (project_id, dedup_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='事实更正/撤回与对抗复现失败触发的幂等复核待办队列';

CREATE INDEX idx_inv_review_queue_status ON investigation_review_queue (project_id, status, pk_id);

CREATE TABLE investigation_project_outcomes (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	version INTEGER UNSIGNED NOT NULL COMMENT '项目结果快照单调递增版本号',
	run_status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '结项快照记录的项目运行状态',
	goal_outcome VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '结项快照记录的目标结果分类',
	summary_json JSON NOT NULL COMMENT '统一结项与覆盖分母摘要快照 JSON',
	finding_reviews_json JSON NOT NULL COMMENT 'Finding 级机器复现、人工复核与复测进度状态映射',
	parent_version INTEGER UNSIGNED COMMENT '上一结果快照版本号；首次快照为空',
	reason TEXT COMMENT '生成新结果快照版本的原因',
	created_by VARCHAR(128) NOT NULL COMMENT '创建或提交该记录的主体标识',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_project_outcome UNIQUE (project_id, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='不可变项目结果版本快照（含统一结项摘要、机器复现、人工复核与复测进度）';

CREATE TABLE investigation_playbooks (
	pk_id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '命名空间内战术记忆条目编号',
	namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定业务环境归属；后台调度与写操作不可跨环境',
	playbook_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '战术记忆类别：tactic/retest_template/false_positive_pattern',
	tech_stack VARCHAR(128) NOT NULL COMMENT '适用的组件或框架技术栈指纹',
	waf_type VARCHAR(64) COMMENT '适用的网关或 WAF 类型指纹',
	auth_arch VARCHAR(64) COMMENT '适用的鉴权架构指纹',
	title VARCHAR(200) NOT NULL COMMENT '展示标题',
	status VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '业务状态，由所属场景状态机维护',
	provenance_json JSON NOT NULL COMMENT '脱敏实证来源（机器复现、人工确认、零敏感检查）',
	content_json JSON NOT NULL COMMENT '结构化战术探测序列、检查清单或回归模板正文',
	shadow_eval_json JSON COMMENT 'Shadow 离线回测对照指标与门禁结论',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (pk_id),
	CONSTRAINT uniq_inv_playbook_id UNIQUE (namespace, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='经对抗复现与 Shadow 回测门禁准入的技术栈战术记忆、回归复测模板与误报反例库';

CREATE INDEX idx_inv_playbook_match ON investigation_playbooks (namespace, status, tech_stack, pk_id);

CREATE TABLE security_findings (
	id BIGINT UNSIGNED NOT NULL COMMENT '自增主键' AUTO_INCREMENT,
	project_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属项目业务标识',
	finding_key VARCHAR(512) NOT NULL COMMENT '项目内漏洞结论的稳定业务键',
	title VARCHAR(300) NOT NULL COMMENT '展示标题',
	threat_class VARCHAR(128) NOT NULL COMMENT '威胁类别',
	severity VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '风险严重程度',
	poe_level TINYINT UNSIGNED NOT NULL COMMENT '实证阶梯 0-4：1 响应差异，2 结构化操纵，3 取出真实数据，4 严重影响' DEFAULT '0',
	verification_status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '实证状态：verified/unverified/blocked/not_assessed/false_positive' DEFAULT 'not_assessed',
	cwe_ids_json JSON NOT NULL COMMENT '关联 CWE 编号列表',
	risk_summary TEXT COMMENT '风险摘要',
	report LONGTEXT NOT NULL COMMENT '完整可读报告；不用于反向解析业务状态',
	created_at DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
	updated_at DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
	PRIMARY KEY (id),
	CONSTRAINT uniq_security_findings_key UNIQUE (project_id, finding_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Project-scoped security report';

CREATE INDEX idx_security_findings_list ON security_findings (project_id, severity, id);

INSERT INTO model_settings (id, version, stage_routes_json, admission_json, updated_at) VALUES (1, 0, JSON_OBJECT(), JSON_OBJECT('max_active_runs', 'auto', 'max_running_projects', 5), UTC_TIMESTAMP(6));
