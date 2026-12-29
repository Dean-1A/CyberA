-- Agent Dispatcher MySQL 5.7 target schema for a new empty database.
-- Apply through the database-change process; the service never executes MySQL DDL.
-- Table/column comments and uniq_ names are checked against SQLAlchemy metadata.

SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE `agent_runs` (
  `pk_id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT COMMENT '自增主键',
  `id` VARCHAR(128) NOT NULL COMMENT 'Server 提供的全局 Run 标识',
  `namespace` VARCHAR(64) NOT NULL COMMENT '稳定业务环境归属；调度、回调与资源恢复不可跨环境',
  `client_id` VARCHAR(128) NOT NULL COMMENT '提交任务的已注册客户端标识',
  `status` VARCHAR(32) NOT NULL COMMENT '当前状态，由对应业务状态机维护',
  `spec_json` LONGTEXT NOT NULL COMMENT '规范化且不可变的 AgentRunSpecV1',
  `llm_route_json` TEXT NULL COMMENT '非密钥模型路由快照，不参与 RunSpec 哈希',
  `llm_session_json` TEXT NULL COMMENT '池会话的稳定文件引用、UUID、初始化和环境身份',
  `llm_session_origin` VARCHAR(128) NULL COMMENT '池会话原始 Run，用于续接互斥与身份恢复',
  `llm_wait_reason` VARCHAR(128) NULL COMMENT '最近额度等待原因，用于事件去重',
  `spec_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '规范化执行规格的 SHA-256 摘要',
  `runtime_kind` VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '运行时类型，如 docker',
  `max_attempts` INT UNSIGNED NOT NULL COMMENT '允许的最大执行尝试次数',
  `attempt_count` INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '已创建的执行尝试次数',
  `next_attempt_at` DATETIME(6) NULL COMMENT '下一次允许尝试的时间，UTC',
  `submission_id` VARCHAR(256) NULL COMMENT '结果提交的幂等标识',
  `payload_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL COMMENT '规范化提交内容的 SHA-256 摘要',
  `result_json` LONGTEXT NULL COMMENT '通过校验的结构化执行结果',
  `cancel_reason` TEXT NULL COMMENT '取消执行的原因',
  `cancel_action` VARCHAR(16) NULL COMMENT '取消时对执行环境采取的动作',
  `error_code` VARCHAR(128) NULL COMMENT '最近一次执行失败的错误码',
  `error_detail` TEXT NULL COMMENT '最近一次执行失败的详细原因',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `updated_at` DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
  `finished_at` DATETIME(6) NULL COMMENT '执行结束时间，UTC',
  PRIMARY KEY (`pk_id`),
  UNIQUE KEY `uniq_agent_runs_id` (`id`),
  KEY `idx_agent_runs_llm_session` (`llm_session_origin`),
  KEY `idx_agent_runs_claim` (`namespace`, `runtime_kind`, `status`, `next_attempt_at`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='执行任务及不可变规格、结果与重试状态';

CREATE TABLE `agent_run_attempts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT COMMENT '自增主键',
  `run_id` VARCHAR(128) NOT NULL COMMENT '所属执行任务的业务标识',
  `attempt` INT UNSIGNED NOT NULL COMMENT 'Run 内的执行尝试序号',
  `status` VARCHAR(32) NOT NULL COMMENT '当前状态，由对应业务状态机维护',
  `worker_replica` VARCHAR(256) NOT NULL COMMENT '持有执行租约的 Worker 副本标识',
  `token_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '执行尝试令牌摘要，不保存明文令牌',
  `approval_token_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL COMMENT '审批能力令牌摘要，不保存明文令牌',
  `tool_token_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL COMMENT '仅限本次 attempt 的非终态工具/控制 capability 摘要',
  `lease_expires_at` DATETIME(6) NOT NULL COMMENT 'Worker 执行租约到期时间，UTC',
  `environment_id` VARCHAR(128) NULL COMMENT '关联执行环境的业务标识',
  `session_id` VARCHAR(256) NULL COMMENT '编码 Agent 会话标识，用于会话续接',
  `budget_json` TEXT NULL COMMENT '本次执行预算、实际轮数/耗时和交接原因；历史为空',
  `control_json` TEXT NULL COMMENT '当前 attempt 最近一条控制指令及确认状态；未确认可重投',
  `browser_json` TEXT NULL COMMENT '项目浏览器操作权及释放回执，不含认证状态',
  `error_code` VARCHAR(128) NULL COMMENT '最近一次执行失败的错误码',
  `error_detail` TEXT NULL COMMENT '最近一次执行失败的详细原因',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `started_at` DATETIME(6) NULL COMMENT '执行尝试启动时间，UTC',
  `finished_at` DATETIME(6) NULL COMMENT '执行结束时间，UTC',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_agent_run_attempts_number` (`run_id`, `attempt`),
  UNIQUE KEY `uniq_agent_run_attempts_approval_token` (`approval_token_hash`),
  UNIQUE KEY `uniq_agent_run_attempts_tool_token` (`tool_token_hash`),
  KEY `idx_agent_run_attempts_lease` (`status`, `lease_expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='任务执行尝试、Worker 租约与会话映射';

CREATE TABLE `agent_run_events` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT COMMENT '自增主键及跨尝试事件游标',
  `run_id` VARCHAR(128) NOT NULL COMMENT '所属执行任务的业务标识',
  `attempt` INT UNSIGNED NOT NULL COMMENT 'Run 内的执行尝试序号',
  `seq` BIGINT UNSIGNED NOT NULL COMMENT '同一执行尝试内的事件递增序号',
  `kind` VARCHAR(32) NOT NULL COMMENT '事件类型，如 think、tool_use、tool_result',
  `content` MEDIUMTEXT NOT NULL COMMENT '事件正文或序列化内容',
  `tool_name` VARCHAR(256) NULL COMMENT '工具调用名称',
  `model` VARCHAR(256) NULL COMMENT '产生事件的模型名称',
  `agent_id` VARCHAR(256) NULL COMMENT '产生事件的 Agent 标识',
  `parent_id` VARCHAR(256) NULL COMMENT '父 Agent 标识，用于归属子 Agent 事件',
  `call_id` VARCHAR(256) NULL COMMENT '工具调用标识，用于配对输入与输出',
  `turn_index` INTEGER NULL COMMENT '本次 attempt 内的模型轮次归属；历史/系统事件为空',
  `input_tokens` BIGINT UNSIGNED NULL COMMENT '事件记录的输入 Token 数',
  `output_tokens` BIGINT UNSIGNED NULL COMMENT '事件记录的输出 Token 数',
  `cache_read_tokens` BIGINT UNSIGNED NULL COMMENT '事件记录的缓存读取 Token 数',
  `cache_write_tokens` BIGINT UNSIGNED NULL COMMENT '事件记录的缓存写入 Token 数',
  `is_error` TINYINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '是否为错误事件：0 否，1 是',
  `recorded_at` DATETIME(6) NOT NULL COMMENT '事件记录时间，UTC',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_agent_run_events_seq` (`run_id`, `attempt`, `seq`),
  KEY `idx_agent_run_events_cursor` (`run_id`, `id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='按执行尝试排序的 Agent 轨迹与用量事件';

CREATE TABLE `callback_outbox` (
  `pk_id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT COMMENT '自增主键',
  `id` VARCHAR(128) NOT NULL COMMENT '回调投递的业务标识',
  `run_id` VARCHAR(128) NOT NULL COMMENT '所属执行任务的业务标识',
  `client_id` VARCHAR(128) NOT NULL COMMENT '提交任务的已注册客户端标识',
  `callback_ref` VARCHAR(128) NOT NULL COMMENT '客户端配置中的回调目标引用',
  `payload_json` LONGTEXT NOT NULL COMMENT '待投递的结构化回调内容',
  `payload_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '规范化提交内容的 SHA-256 摘要',
  `status` VARCHAR(16) NOT NULL COMMENT '当前状态，由对应业务状态机维护',
  `attempts` INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '已执行的回调投递次数',
  `next_attempt_at` DATETIME(6) NOT NULL COMMENT '下一次允许尝试的时间，UTC',
  `last_error` TEXT NULL COMMENT '最近一次回调投递错误',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `delivered_at` DATETIME(6) NULL COMMENT '回调成功投递时间，UTC',
  PRIMARY KEY (`pk_id`),
  UNIQUE KEY `uniq_callback_outbox_id` (`id`),
  KEY `idx_callback_outbox_delivery` (`status`, `next_attempt_at`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='结果回调发件箱与可靠投递重试状态';

CREATE TABLE `execution_environments` (
  `pk_id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT COMMENT '自增主键',
  `id` VARCHAR(128) NOT NULL COMMENT 'Dispatcher 分配的执行环境标识',
  `namespace` VARCHAR(64) NOT NULL COMMENT '稳定业务环境归属；调度、回调与资源恢复不可跨环境',
  `client_id` VARCHAR(128) NOT NULL COMMENT '提交任务的已注册客户端标识',
  `environment_key_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '环境复用键的 SHA-256 摘要',
  `runtime_kind` VARCHAR(16) NOT NULL COMMENT '运行时类型，如 docker',
  `runtime_profile` VARCHAR(128) NOT NULL COMMENT '运行时资源及安全配置名称',
  `deployment_id` VARCHAR(128) NOT NULL COMMENT '运行时部署实例标识',
  `external_id` VARCHAR(256) NULL COMMENT '外部运行时中的沙箱或容器标识',
  `state` VARCHAR(32) NOT NULL COMMENT '执行环境生命周期状态',
  `spec_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '创建执行环境时的规格 SHA-256 摘要',
  `links_json` TEXT NULL COMMENT '运行时访问地址及令牌等敏感连接信息',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `updated_at` DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
  `last_used_at` DATETIME(6) NOT NULL COMMENT '执行环境最后使用时间，UTC',
  PRIMARY KEY (`pk_id`),
  UNIQUE KEY `uniq_execution_environments_id` (`id`),
  UNIQUE KEY `uniq_execution_environments_key` (`namespace`, `client_id`, `runtime_kind`, `environment_key_sha256`),
  KEY `idx_execution_environments_state` (`namespace`, `state`, `updated_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='执行环境身份、复用键与运行时访问地址';

CREATE TABLE `approval_requests` (
  `pk_id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT COMMENT '自增主键',
  `id` VARCHAR(128) NOT NULL COMMENT '审批请求的业务标识',
  `run_id` VARCHAR(128) NOT NULL COMMENT '所属执行任务的业务标识',
  `attempt` INT UNSIGNED NOT NULL COMMENT 'Run 内的执行尝试序号',
  `tool` VARCHAR(128) NOT NULL COMMENT '申请审批的工具名称',
  `tool_call_id` VARCHAR(256) NOT NULL COMMENT '申请审批的工具调用标识',
  `fingerprint` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '审批请求内容指纹，用于尝试内去重',
  `command` TEXT NOT NULL COMMENT '待审批的原始命令',
  `rationale` TEXT NULL COMMENT 'Agent 提交的执行理由',
  `audit_reason` TEXT NULL COMMENT '触发审批的策略审计理由',
  `status` VARCHAR(16) NOT NULL COMMENT '当前状态，由对应业务状态机维护',
  `note` TEXT NULL COMMENT '审批决策备注',
  `decided_by` VARCHAR(256) NULL COMMENT '作出审批决策的操作者标识',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `expires_at` DATETIME(6) NOT NULL COMMENT '审批请求过期时间，UTC',
  `decided_at` DATETIME(6) NULL COMMENT '审批决策时间，UTC',
  `consumed_at` DATETIME(6) NULL COMMENT '审批授权被工具消费的时间，UTC',
  `pending_fingerprint` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin GENERATED ALWAYS AS (CASE WHEN `status` = 'pending' THEN `fingerprint` ELSE NULL END) VIRTUAL COMMENT '待审批时等于 fingerprint 的生成列，保证同一尝试内相同命令最多一条待审批请求',
  PRIMARY KEY (`pk_id`),
  UNIQUE KEY `uniq_approval_requests_id` (`id`),
  UNIQUE KEY `uniq_approval_requests_pending_fingerprint` (`run_id`, `attempt`, `pending_fingerprint`),
  KEY `idx_approval_requests_pending` (`status`, `expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='按执行尝试隔离的工具审批请求与审计记录';

CREATE TABLE `llm_keys` (
  `key_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定额度配置标识',
  `display_name` VARCHAR(200) NOT NULL COMMENT '管理页面展示名称',
  `base_url` VARCHAR(2048) NOT NULL COMMENT '默认网关地址，不含凭据、查询串或片段',
  `secret_ciphertext` VARBINARY(8192) NOT NULL COMMENT '版本、随机 nonce、密文及认证标签，不对外输出',
  `encryption_key_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '密文版本，固定 v1，主密钥不落库',
  `credential_fingerprint` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '凭据 SHA-256，用于检测轮换，不对外输出',
  `credential_version` BIGINT UNSIGNED NOT NULL COMMENT '供应商凭据轮换版本' DEFAULT '1',
  `concurrency_limit` INTEGER UNSIGNED NOT NULL COMMENT '共享 Agent 并发上限',
  `in_use` INTEGER UNSIGNED NOT NULL COMMENT '当前占用，包含停止未确认的执行' DEFAULT '0',
  `enabled` TINYINT UNSIGNED NOT NULL COMMENT '是否允许新分配' DEFAULT '1',
  `last_allocated_at` DATETIME(6) COMMENT '最近分配时间，用于公平排序',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `updated_at` DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
  PRIMARY KEY (`key_id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='认证加密的网关凭据及跨模型共享的 Agent 额度';

CREATE TABLE `llm_models` (
  `model_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定逻辑模型标识',
  `display_name` VARCHAR(200) NOT NULL COMMENT '管理页面展示名称',
  `api` VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '模型协议：openai-responses、openai-completions 或 anthropic-messages',
  `context_window` INTEGER UNSIGNED NOT NULL COMMENT '模型上下文窗口 Token 上限',
  `max_tokens` INTEGER UNSIGNED NOT NULL COMMENT '模型单次输出 Token 上限',
  `thinking` VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT 'Pi 推理档位',
  `enabled` TINYINT UNSIGNED NOT NULL COMMENT '是否允许新分配' DEFAULT '1',
  `model_revision` BIGINT UNSIGNED NOT NULL COMMENT '逻辑模型参数版本' DEFAULT '1',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `updated_at` DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
  PRIMARY KEY (`model_id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='阶段引用的逻辑模型目录及能力参数';

CREATE TABLE `llm_key_models` (
  `key_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定额度配置标识',
  `model_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定逻辑模型标识',
  `upstream_model` VARCHAR(256) NOT NULL COMMENT '该网关实际请求模型名称',
  `enabled` TINYINT UNSIGNED NOT NULL COMMENT '是否允许新分配' DEFAULT '1',
  `binding_revision` BIGINT UNSIGNED NOT NULL COMMENT '实际模型名版本，重建也须递增' DEFAULT '1',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `updated_at` DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
  PRIMARY KEY (`key_id`, `model_id`),
  KEY `idx_llm_key_models_model` (`model_id`, `enabled`, `key_id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='Key 与逻辑模型多对多绑定，不重复存储额度';

CREATE TABLE `llm_key_leases` (
  `run_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属执行任务的业务标识',
  `attempt` INTEGER UNSIGNED NOT NULL COMMENT 'Run 内的执行尝试序号',
  `key_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定额度配置标识',
  `model_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定逻辑模型标识',
  `upstream_model` VARCHAR(256) NOT NULL COMMENT '该网关实际请求模型名称',
  `binding_revision` BIGINT UNSIGNED NOT NULL COMMENT '实际模型名版本，重建也须递增',
  `credential_version` BIGINT UNSIGNED NOT NULL COMMENT '供应商凭据轮换版本',
  `state` VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT 'reserved/running/releasing/uncertain/released，停止确认后才能释放',
  `lease_expires_at` DATETIME(6) NOT NULL COMMENT '心跳到期时间，不是执行停止证明',
  `environment_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin COMMENT '关联执行环境的业务标识',
  `process_ref` JSON COMMENT '可恢复进程控制身份及启动栅栏，不含密钥',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `released_at` DATETIME(6) COMMENT '确认停止后的释放时间',
  PRIMARY KEY (`run_id`, `attempt`),
  KEY `idx_llm_leases_key_state` (`key_id`, `state`),
  KEY `idx_llm_leases_recover` (`state`, `lease_expires_at`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='执行尝试额度租约及停止确认证据';

CREATE TABLE `llm_binding_faults` (
  `key_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定额度配置标识',
  `model_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '稳定逻辑模型标识',
  `binding_revision` BIGINT UNSIGNED NOT NULL COMMENT '实际模型名版本，重建也须递增',
  `credential_version` BIGINT UNSIGNED NOT NULL COMMENT '供应商凭据轮换版本',
  `state` VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '供应商绑定状态：quota_exhausted 或 available',
  `state_revision` BIGINT UNSIGNED NOT NULL COMMENT '故障状态修订号，用于管理员清除的并发校验' DEFAULT '1',
  `fault_json` TEXT NOT NULL COMMENT '脱敏供应商故障详情，无凭据或请求内容',
  `run_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT '所属执行任务的业务标识',
  `attempt` INTEGER UNSIGNED NOT NULL COMMENT 'Run 内的执行尝试序号',
  `created_at` DATETIME(6) NOT NULL COMMENT '创建时间，UTC',
  `updated_at` DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
  `cleared_at` DATETIME(6) COMMENT '管理员显式清除故障时间，同时拒绝此前租约的迟到故障',
  PRIMARY KEY (`key_id`, `model_id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='绑定供应商额度故障状态，与配置启用和并发占用分离';

CREATE TABLE `llm_config_state` (
  `id` TINYINT UNSIGNED NOT NULL COMMENT '配置单例，固定为 1',
  `version` BIGINT UNSIGNED NOT NULL COMMENT '成功应用配置的乐观并发修订号' DEFAULT '0',
  `updated_at` DATETIME(6) NOT NULL COMMENT '最后更新时间，UTC',
  PRIMARY KEY (`id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC COMMENT='页面配置修订号单例，不用于副本协调';

INSERT INTO `llm_config_state` (`id`, `version`, `updated_at`) VALUES (1, 0, UTC_TIMESTAMP(6));
