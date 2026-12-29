---
name: dast-surface-api-abuse
description: 对已测绘的 REST、GraphQL、WebSocket 与 SOAP 接口执行授权安全验证，覆盖认证、对象级与功能级越权（BOLA/IDOR/BFLA）、JWT/OAuth、GraphQL、业务逻辑、竞态与过度数据暴露；接口面测绘用 dast-recon-api-mapping，发现分流与评级必读 dast-ops-finding-gate。
---

# API 接口安全验证

本技能承接 `dast-recon-api-mapping` 产出的接口与参数清单，在授权范围内对业务接口做可证伪的安全验证。所有发现交付前必过 [发现质量门槛](../dast-ops-finding-gate/SKILL.md#结论门槛) 与反证检查。

## 权限证明与测试边界

- **两种有效的越权证明**：身份间越权（BOLA/IDOR/BFLA）须以双账号或不同角色的受控对象归属对照证实；完全缺失鉴权时，用全新匿名会话读取已知私有且未共享的受控对象唯一标记（配合同形公开对象负对照）同样成立，细则见 [CyberAgent 专项补查](references/cyberagent.md)。
- **测试账号保全**：删除、降权、角色变更、成员移除、MFA/登录方式改动等破坏性写操作，仅以本项目自建临时子对象、未接受邀请或不存在 ID 为目标；预置账号 A/B 只作调用者，保持其基线权限完好。
- **最小影响取证**：单条受控记录或跨测试账号对照即足以证明越权，禁止批量拖库或真实用户数据外带；并发竞态控制在少量并发请求，禁止压测或造成拒绝服务。
- **原语与假设沉淀**：将可复用的凭据、对象 ID 池、角色边界记入 `record_primitive`（失效或测完后用 `update_primitive` 更新状态）；未证实或已证伪的方向用 `upsert_hypothesis`（带 `add_disproof`）记录，避免后续 Step 重复试错。

## CyberAgent 工具与流量纪律

- **批量只读越权初筛**：多接口、多账号的只读对象替换优先用 `run_tier0_prescreen`（`mode="idor_diff"`）做零模型成本的确定性差分，筛掉 HTTP 200 软拒绝后再人工深挖高嫌疑端点。
- **带身份重放**：CLI/脚本重放通过 `browser_session gateway_grant` 申请当前站点的授权头（`X-CyberAgent-Identity`），经项目网关自动注入会话凭据；**单个 `gateway_grant` 令牌有效期 15 分钟，每次 Run 尝试最多签发 16 个 `gateway_grant` 令牌**，并受 `egress-gateway` 的 `noise_governor` 限速约束，切勿用于大字典暴力扫描，禁止在命令或产物中写入明文 Cookie/Authorization。
- **流量与 WebSocket 取证**：HTTP 对照直接用 `traffic_search` + `traffic_get` 核对并引用 `traffic_refs`；WebSocket 握手与双向消息帧使用 `traffic_messages` 检索，不靠猜测拼装证据。

## 验证维度与方法

### 1. 认证、令牌与中间凭证

- **JWT / 会话票据**：用 `curl` + `python3`/`jq` 核查签名校验边界（`alg: none`、非对称公钥误作对称密钥、过期与签发者/受众校验、`kid` 路径或查询注入、弱签名密钥仅在已有公开/前端线索时对照验证）。
- **OAuth / SSO / 多步流程**：核对 `redirect_uri` 约束、`state`/PKCE 缺失、回调失败分支是否误签发凭证、以及票据兑换跳步与重放，流程状态机与负对照见 [中间凭证与流程状态](references/intermediate-credentials.md)。

### 2. 对象级与功能级越权（BOLA / IDOR / BFLA）

- **对象归属矩阵**：对路径 ID、Query/Body 对象引用、批量接口数组元素、异步导出任务与分享链接，执行「持有者 A 正常对照 ↔ 无权账号 B / 匿名异常请求 ↔ 公开对象负对照」；先跑 `run_tier0_prescreen(mode="idor_diff")` 缩小范围。
- **功能与版本边界**：普通角色直调管理端点、HTTP 方法互换（`GET`/`POST`/`PUT`/`PATCH`/`DELETE`）、旧版路由回退（`/v1/` vs `/v2/`）以及批量体混入高权对象 ID。
- **多来源身份消歧**：当请求同时携带会话、业务主体字段或内部转发头时，交换来源 A/B 的受控值区分授权键与路由/限流键，见 [身份与对象](references/cyberagent.md#身份与对象)。

### 3. GraphQL 专项

- **Schema 与访问面**：按完整内省 → 精简内省 → 最小 `__schema { types { name } }` 三级探测；检查字段拼写建议报错与未鉴权 Playground/GraphiQL。
- **授权与批量**：验证 mutation 能否经 GET 触发、批量数组/多别名查询是否绕过逐操作鉴权或限流、嵌套对象遍历是否越过父对象权限边界。

### 4. 输入解释、批量赋值与解析器

- **批量赋值与参数污染**：对比接口响应与前端展示，测试额外敏感字段（`role`、`isAdmin`、`tenantId`、`status`、`ownerId`）绑定与重复键覆盖；验证 `Content-Type` 切换（JSON/XML/Form）是否触发不同解析链。
- **服务端请求与解析器**：NoSQL 运算符注入、Webhook/导入类 URL 的 SSRF、XML 外部实体、对象反序列化与二次存储解释，按 [服务端请求与解析器](references/requests-and-parsers.md) 验证；SQL、表达式与模板注入路由见 [注入专项选择](references/cyberagent.md#注入专项选择)。

### 5. 业务逻辑、状态机与并发额度

- **状态迁移与权益绑定**：核查审批跳步、撤销/解绑后旧权限残留、异步任务执行时身份与创建时快照不一致，详见 [状态、绑定与权益](references/state-and-entitlements.md)。
- **交易计量与配额并发**：核查价格/数量/币种/负值/舍入边界、优惠券与退款状态一致性，以及少量并发下的 TOCTOU 重复兑现，详见 [交易、计量与额度](references/transactions-and-quotas.md)。

### 6. WebSocket 与实时通道

- 利用 `traffic_messages` 核对握手鉴权、频道订阅鉴权与逐消息对象归属；验证登出或降权后既有长连接是否残留原权限、跨站握手（CSWH）是否校验 `Origin`，以及消息类型混淆。

### 7. 限流、信任边界与过度数据暴露

- **限流与路径解析边界**：仅发送 `X-Forwarded-For` / `X-Real-IP` 响应变化不构成漏洞，必须证明实际突破了受保护操作的安全限制（如验证码/口令重试防护失效或授权绕过），且严禁高并发打流；路径归一化、代理与网关解析差异统一转交 [HTTP 与网关边界](../dast-surface-http-boundary/SKILL.md)。
- **过度暴露与分页边界**：比对 API 原始响应与页面渲染字段，核查敏感字段泄露、大分页上限与详细内部堆栈；涉及数据泄露量级时遵循 [数据泄露量级与证据口径](../dast-ops-finding-gate/references/impact-quantification.md)。

## 覆盖登记与收口

- 单接口或一组关联接口分析告一段落后，调用 `record_risk_coverage` 按风险类（`access_control`、`authn`、`business_logic`、`injection`、`ssrf`、`info_disclosure`、`deserialization` 等）登记 `reported` / `no_issue_found` / `not_applicable` / `needs_followup`，`evidence` 引用已核对的 Fact、观察或流量 ID（注入覆盖细则见 [注入覆盖记录](references/cyberagent.md#注入覆盖记录)）。
- 交付漏洞前必须核对 `dast-ops-finding-gate`：保留可复现请求/响应对及 `traffic_refs`（`baseline` / `proof` / `verification`），标明是否可安全重放；同根因新增受影响面使用 `merge_into_finding_id` 并入原 Finding，被证伪条目调用 `withdraw_finding`。
