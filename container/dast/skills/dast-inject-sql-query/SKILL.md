---
name: dast-inject-sql-query
description: 对查询、筛选、排序、分页、报表及保存后查询的接口验证 SQL 注入，结合输入上下文、DBMS 语法差分、布尔对照、报错、时延与二阶触发区分真实注入和业务差异；不以已有数据库报错为启动前提。
---

# SQL 注入验证

## 职责与任务

判断接口中的可控输入是否改变数据库查询语义，并验证实际影响。搜索、筛选、对象查询、排序、分页、批量操作和导出都可能形成查询输入；无报错、使用 ORM 或返回 JSON 均不能独立排除 SQL 注入。

## 调查原则与上下文规则

- **输入面与隔离**：从正常请求识别方法、身份、参数位置、类型和业务结果。检查 path、query、表单、JSON 嵌套值与数组；Header、Cookie、字段名和文件元数据有进入查询的依据时纳入。记录实际测试位置，不把一个参数的结果推广到整个接口。
- **上下文区分**：区分数据值（数值/字符串）、标识符（表名/列名）、`ORDER BY` 排序方向与表达式、JSON 字段键/路径以及 `IN (...)` 列表结构。`ORDER BY` 位置无法直接拼接常规 `UNION`，应以 `CASE WHEN` 条件排序差分或合法/非法列名报错对照验证；JSON 请求中分别对照键值、键名与过滤运算符，避免破坏 JSON 语法导致框架层 400 掩盖后端行为。详见 [查询上下文与二阶触发](references/query-contexts.md)。
- **对照与通道**：保持身份、对象和请求结构一致，比较正常输入与只改变待测片段的对照。布尔条件应能稳定切换同一业务结果；报错应与输入语法相关并辅以可控行为复核；时延验证须结合交错的正常请求、相反条件与重复观测，排除网络抖动与排队。
- **带外与二阶触发**：需带外验证时使用 `allocate_oob_token` 生成本次独有标记并用 `poll_oob_interactions` 核对回连时间与来源，单次回连仅证明外发能力。保存的输入可能在后续报表、导出或后台任务中进入查询，关联写入对象、触发动作与读取结果，验证后及时清理测试数据。

## DBMS 语法差分参考

当输入已表现出语法敏感性时，用最小只读差分确认后端数据库族（不盲投大字典）：

| 数据库 | 字符串拼接 | 行注释 | 标识符引号 | 只读元数据/时延特征 |
| --- | --- | --- | --- | --- |
| **MySQL / MariaDB** | `CONCAT(a,b)` 或空格 | `-- `（尾部须空格）、`#` | `` `col` `` | `@@version`、`SLEEP(n)` |
| **PostgreSQL** | `a\|\|b` | `--` | `"col"` | `version()`、`pg_sleep(n)` |
| **MSSQL** | `a+b` | `--` | `[col]` | `@@VERSION`、`WAITFOR DELAY` |
| **Oracle** | `a\|\|b` | `--` | `"COL"` | `v$version`、`FROM dual` |
| **SQLite** | `a\|\|b` | `--` | `"col"` | `sqlite_version()`、`sqlite_master` |

## 工具选择与网关预算

- `sqlmap` 仅用于已确认可稳定重放的请求和明确参数（可用性以 Worker 能力清单为准）：必须加 `--batch` 避免交互挂起，HTTPS 目标加 `--force-ssl`，用 `-r <req.txt>`、`-p <param>` 限定参数，并使用独立 `--output-dir` 保存产物，避免旧会话缓存污染结论。
- **严格控制请求预算**：带身份测试通过 `browser_session gateway_grant` 取得 `X-CyberAgent-Identity` 头传入 `-H`（请求文件内不写明文 Cookie/Authorization）；**单个 `gateway_grant` 令牌有效期 15 分钟，每次 Run 尝试最多签发 16 个 `gateway_grant` 令牌**，同时请求仍受 `egress-gateway` 的 `noise_governor` 限速约束，因此务必收窄 `-p`、合理设置 `--technique` / `--level` / `--risk`，禁止在写接口盲开高 risk 破坏测试数据。
- 工具告警必须回到单条真实请求做正常/异常对照复核，不直接以工具输出作为 Finding 证据。

## 产出与收口

按 [API 注入覆盖记录](../dast-surface-api-abuse/references/cyberagent.md#注入覆盖记录) 调用 `record_risk_coverage`（`risk_area="injection"`）登记具体输入位置、已试机制、触发阶段与缺口；负面结论限定到已测身份、参数、查询上下文与检测通道。

交付遵循 [发现质量门槛](../dast-ops-finding-gate/SKILL.md)：证明查询语义受控，并以受控数据访问或实测影响支撑评级；保留正常对照与验证请求的 `traffic_refs`。
