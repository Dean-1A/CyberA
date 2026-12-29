---
name: dast-recon-api-mapping
description: 从 SPA/MPA 前端恢复后端 API、路由、参数与 UI 触发点，覆盖 bundle 静态提取、免凭证运行时采集与权限树还原。需要批量恢复某站点的接口面与参数面时使用；前端加解密/签名、路由守卫与 DOM Sink 白盒逻辑审计用 dast-recon-frontend-audit；批量 URL 存活与目录发现用 dast-recon-scanner-cli；接口漏洞验证用 dast-surface-api-abuse。
---

# API Recon（前端 API 测绘）

在授权项目内，尽可能完整地恢复目标的**后端 API**（路径、方法、参数、响应）、**前端路由**和**UI 触发点**（页签、弹窗、表格操作等）。本技能只做接口面与参数面测绘，不 hunting 漏洞——漏洞验证交给 `dast-surface-api-abuse`，混淆 JS 拆包后的加解密/签名算法、业务状态机与 DOM Sink 审计交给 `dast-recon-frontend-audit`。

## 完成标准

宣告测绘完成前逐项核对：

- 静态提取产出 `api_static.txt`、`routes.txt`、`js/`；运行时至少跑过 depth 或 coverage 一种模式
- 进入业务壳内：访问业务路径不会落回 `/login`（注意 hash 路由）
- 参数经多样本差分合并为 `params_merged.json`，标注置信度；单次样本不能定必填/选填
- 模块页空白时做过权限树还原并重跑运行时，直到模块级 API 出现
- 产出合并报告（`site_map.json`、`api_merged.txt`），如实记录 runtimeMode、覆盖数、未覆盖模块与限制；发现的服务与端点全部经 `record_observations` 入库

## 两种手段

| 手段 | 产出 | 局限 |
|---|---|---|
| **静态**（JS bundle 提取） | 完整路径、路由草稿、参数字段候选 | 无 HTTP 方法；漏运行时拼接的 URL |
| **运行时**（免凭证采集） | 方法 + 请求体 + 响应 + 动态 URL + WS/SSE；多样本补参数 | 页面必须真正渲染请求才触发 |

运行模式：**depth**（`runtime_harvest.js`，批量可复现，含 WS/SSE）、**coverage**（浏览器 + `preload.js` 点击页签/弹窗/表格）、**both**（最全最慢）。按目标类型和已有证据选择，静态永远是运行时受阻时的兜底。

## 边界（授权契约）

- 只记录出站请求。stub/mock 下后端返回什么都不重要——重要的是前端还会调用哪些接口
- 可 hook + stub 绕过**客户端**登录门禁，禁止真实登录提交、索要或猜测凭据；登录后的接口面只通过已发布身份探索（见下节）
- 空数据、空表格、占位 UI 都是预期结果，不因此切换到真实登录或漏洞测试
- 覆盖性点击同样禁止不可逆操作（删除、导出敏感数据、批量写入）
- 免授权报错探测（发不完整请求读 400 推断参数）属于参数测绘，不是漏洞测试

## 带身份的探索

项目有已发布身份（`browser_session list` 返回 site/account/version）且免凭证结果停在登录壳、模块空白或需要按角色对照时，用 `browser_session open` 按明确身份打开隔离浏览器，在真实站点上点出登录后的菜单与模块。身份归属以实验页面自身观察到的请求为准，录制网关补充方法、参数与响应；A、B（必要时加匿名）分别走同样入口，产出带真实 ID、按角色标注的 `api_by_role.json`。交互只限读取与导航，不可逆操作和会使共享会话失效的入口（登出、注销、改密）只记录不触发。做法与产出见 [references/authenticated-recon.md](references/authenticated-recon.md)。

## 免凭证运行时策略

三道门是本技能的方法论核心，逐门确认后写入 `config.json`：

| 门 | 问题 | 未通过的表象 |
|---|---|---|
| **渲染门** | 应用如何判定已登录（storage key、容器、编码） | 停在登录页 |
| **拦截器门** | 什么响应码触发跳转登录（字段名、成功值） | 全部请求被弹回 |
| **内容门** | 菜单/权限从哪来（权限 API、消费代码） | 进了壳但模块空白 |

stub 三层：L1 精确 stub（登录/权限/引导接口）→ L2 负向修补（未登录码改成功码）→ L3 兜底（未匹配 `/api` 返回空成功体撬开 UI）。逆向 grep recipes 与 config 模板见 [references/three-gates.md](references/three-gates.md)、[references/config-template.md](references/config-template.md)。

## 脚本导航

`scripts/` 是参考模板：先读 → 按目标改写 → 复制进任务目录（如 `recon/`）运行，改动记入报告；不合身就按方法论重写，只借鉴结构。

| 脚本 | 用途 | 常见适配点 |
|---|---|---|
| `harvest_static.py` | 解析 HTML/manifest、下载 chunk、静态提取 API 与路由 | endpoint 正则、publicPath、方言不匹配时调整 |
| `spider_mpa.py` | MPA 表单/链接/内联 API 爬取 | `--exclude` 破坏性链接、cookie、深度 |
| `runtime_harvest.js` | depth 模式批量采集（Puppeteer） | neutralize 字段、stub、routes、代理与超时 |
| `preload.js` | coverage 模式 document-start 注入 hook | `loginPathRe`、L1 stub、`observe.*` |
| `extract_route_map.py` | 提取 routeMap/别名 → `route_map.json` | routeMap 正则、KEY 命名模式 |
| `build_perm_tree.py` | 权限树还原 + 自动生成 stub | `ROOTS`/前缀父子启发式 |

参数恢复是方法论而非脚本：锚窗口扩展 + UI 绑定链 + 多样本差分 + 报错驱动推断，见 [references/parameter-recovery.md](references/parameter-recovery.md)。权限树深潜见 [references/permission-tree.md](references/permission-tree.md)。

## 上下文纪律

- `>100KB` 的 `index-*.js` 禁止直接 Read/grep 进上下文，一律用任务目录脚本批处理
- grep 输出必须 `| head -20` 或 `-m 5`，会话中只留路径摘要，不贴 bundle 片段
- 验证用 `wc -l` / `ls | wc -l`，不整目录读入
- hook 能力矩阵、troubleshooting、加固目标应对见 [references/troubleshooting.md](references/troubleshooting.md)

## 已知盲区

JSVMP、WASM、严格 HMAC/mTLS 阻断运行时 → 静态仍可枚举端点，如实记录限制；RSC/Server Actions 不能完全枚举；条件耦合参数与隐藏参数标「待触发」。服务端逐步校验会话（签名 cookie、服务端渲染菜单）无法 stub 时，改走带身份的探索。
