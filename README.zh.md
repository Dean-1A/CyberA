<div align="center">

<h1>
  <img src="assets/cybera-logo.svg" width="84" align="middle" alt="" /><br />
  CyberA
</h1>

**唯有历经质疑与实证，确定性方成安全。**

*自主推演、严格实证的应用安全探索平台。*

[![Python](https://img.shields.io/badge/python-3.12%2B-3776ab)](server/pyproject.toml)
[![Node.js](https://img.shields.io/badge/node-22.12%2B-339933)](web/package.json)
[![CI](https://img.shields.io/badge/checks-offline%20gates-6b34db)](.github/workflows/ci.yml)

[English](./README.md) | **简体中文**

[快速开始](#快速开始) · [系统架构](#系统架构) · [产品路线图](#产品路线图) · [目录结构](#目录结构) · [开发与测试](#开发与测试) · [技术文档](#技术文档) · [安全规范](SECURITY.md)

</div>

---

CyberA 是一个可自托管的多 Agent 应用安全测试平台，以持久化的 **Fact-Goal-Step（FGS）黑板**作为核心编排引擎。**当前版本完整交付第一阶段：全功能 DAST**，提供开箱即用的动态应用安全测试能力，并为后续的 PoC 复现验证、SAST 代码审计与灰盒融合奠定统一底座。大模型在隔离的 Docker Worker 中负责推理与调查，平台确定性代码负责调度、证据校验、预算控制、人工审批与结项验收。

- **图驱动的多 Agent 编排**：Planner 与 Executor 围绕有类型的 Goal、Step、Fact、攻击原语、假设与 Finding 协同推进，不依赖聊天摘要转述；配合防局部最优调度（等待老化、低产分支惩罚、多 SubGoal 并发分散）、`fresh_session` 会话重置与 `update_primitive` 原语退场，避免探索停滞在单一分支。
- **流量级可追溯证据**：目标流量经由透明录制出口网关（Egress Gateway），在代理层强制执行授权范围校验、按需代注测试凭据并归档原始 HTTP 报文。
- **清晰的职责边界**：业务编排与项目状态由 Server 维护；Docker 执行环境、模型额度租约与运行尝试由独立的 Dispatcher 管理。
- **可控自主执行与对抗式验证**：高风险动作须经过人工审批门禁、Token 与时间预算约束、因果对照契约，以及零历史隔离的质疑验证器（`skeptic_verifier`）与 `enforce` 结项门禁校验。
- **CLI 优先运维与极简工作台**：通过统一的 13 组 `cyber-agent` CLI 完成全链路运维操控，并搭配极简 Web 工作台查看调查图、带人工复核的发现、资产覆盖、人工协同队列与版本化报告，同时内置无后端依赖的本地 Markdown 离线阅读器。

---

## 系统架构

```mermaid
flowchart TB
    CLI["统一 CLI (cyber-agent)<br/>13 组子命令 · CLI 优先运维控制面"]
    UI["Web 工作台 (React)<br/>4 个项目页签 · 人工协同抽屉"]

    subgraph Server["CyberA Server (server/)"]
        API["FastAPI 与项目服务"]
        COORD["RunCoordinator 与 FGS 调度器"]
        VERIFY["实时工具与场景验收门禁"]
        SDB[("业务数据库<br/>项目 · 事实图 · 报告")]
        API --> COORD
        COORD <--> SDB
        VERIFY <--> SDB
    end

    subgraph Dispatcher["Agent Dispatcher (dispatcher/)"]
        RUNS["RunService 与守护循环<br/>队列 · Attempt · 模型租约"]
        EXEC["RunExecutor 与回调发件箱"]
        DDB[("执行数据库<br/>Run · Attempt · Event")]
        RUNS --> EXEC
        RUNS <--> DDB
    end

    subgraph Sandbox["隔离 Docker Worker 与出口网关"]
        WORKER["Pi Worker 容器<br/>15 个 DAST Skills · 浏览器 · Result Tool"]
        GW["Egress Gateway (mitmproxy)<br/>范围拦截 · 凭据代注 · 流量归档"]
        WORKER --> GW
    end

    CLI <--> API
    UI <--> API
    COORD --> RUNS
    EXEC --> WORKER
    WORKER -->|"实时工具与结果回调"| VERIFY
    GW -.->|"录制流量回读"| VERIFY
```

| 模块 | 路径 | 核心职责 |
| --- | --- | --- |
| **统一 CLI（`cyber-agent`）** | [`server/cyber_agent/cli_app/`](./server/cyber_agent/cli_app/) | CLI 优先运维控制面，包含 13 个子命令组（`serve`、`service`、`doctor`、`project`、`watch`、`graph`、`asset`、`finding`、`traffic`、`hitl`、`report`、`model`、`skill`）。 |
| **Server** | [`server/`](./server/) | FGS 规划与执行编排、防局部最优调度、项目生命周期、资产台账、证据验收、报告归档与 REST API。 |
| **Dispatcher** | [`dispatcher/`](./dispatcher/) | 独立执行控制面，负责 Docker 环境生命周期、Pi Agent 执行、LLM Key 租约、审批拦截与可靠回调。 |
| **Web 工作台** | [`web/`](./web/) | 极简运维控制台（纯白 + 腾讯蓝 `#0052D9`），提供默认折叠的窄侧栏（`项目`、`模型与额度`）、4 大项目页签（`调查图`、`发现`、`资产`、`报告`）与顶栏「人工协同」抽屉入口；内含独立离线阅读器 [`report-viewer`](./web/report-viewer/)。 |
| **共享协议包** | [`packages/dispatcher-contracts/`](./packages/dispatcher-contracts/) | Server 与 Dispatcher 共用的 Pydantic 请求、响应、容量与事件契约模型。 |
| **Worker 镜像与技能** | [`container/`](./container/) | Base、DAST 与 Android Worker Dockerfile、透明出口辅助组件与 15 个标准化 DAST 技能包及评测用例。 |
| **部署与网关** | [`deploy/`](./deploy/) | 本地 Docker Compose 栈、环境变量模板、Server 镜像构建文件与流量录制出口网关插件。 |

---

## 产品路线图

CyberA 基于同一套 FGS 黑板与执行 Harness 分五个阶段持续演进，完整规划见 [`docs/roadmap.md`](./docs/roadmap.md)。

| 阶段 | 核心方向 | 状态 |
| --- | --- | --- |
| **第一阶段：完整 DAST** | 自托管全功能 DAST，涵盖被动流量入图、静态采集、Tier-0/1/2 分层执行、HTTP/HTTPS OOB 回调与质疑验证器 | 当前版本（加固完善中） |
| **第二阶段：PoC 验证与复测** | 标准化可执行 PoC 制品、无上下文洁净环境自动复现、一键修复复测（`Verify Fix`）状态追踪 | 规划中 |
| **第三阶段：SAST 与代码审计** | 基于 FGS 的源码审计场景，编排 Semgrep/CodeQL/SCA 工具并结合大模型推理及 PR 增量审计 | 规划中 |
| **第四阶段：灰盒融合** | 代码引导的 DAST、SAST 发现的动态 PoC 实证与根因级修复验证闭环 | 规划中 |
| **第五阶段：安全生态与扩展** | CI/CD 原生集成、SARIF/DefectDojo/工单告警通道与开放 Skill / MCP / Scenario SDK | 规划中 |

---

## 快速开始

### 环境要求

- **Python 3.12+** 与 [uv](https://docs.astral.sh/uv/)
- **Node.js 22.12+** 与 npm
- **MySQL 5.7.8+**（运行本地 Compose 栈或 MySQL 集成测试时需安装 Docker）

### 1. 本地开发启动

在仓库根目录一键安装所有模块依赖：

```bash
make install
```

使用 [`server/sql/mysql_schema.sql`](./server/sql/mysql_schema.sql) 和 [`dispatcher/sql/mysql_schema.sql`](./dispatcher/sql/mysql_schema.sql) 初始化新空库（本地单进程运行 Dispatcher 时也可直接使用 SQLite）。

[Server 模板](./deploy/local/server.env.example)和 [Dispatcher 模板](./deploy/local/dispatcher.env.example)使用 Compose 内网地址。本机配置分别保存在 `server/.env.local` 和 `dispatcher/.env.local`。Server 在本机默认使用 `8000` 端口，模板里的回调地址使用 Compose 内部端口 `8080`。只替换主机名会保留容器端口。

创建 DAST 项目前需完成两项必填配置：
1. 在 `server/.env.local` 中设置 `CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE`（留空会拒绝创建 DAST 项目）。
2. 在工作台 `/settings/models` 页面配置 `reason` 与 `explore` 阶段的模型池。

在独立终端中依次启动服务：

```bash
# 终端 1：启动 Dispatcher (http://127.0.0.1:8090)
bash server/scripts/local/dispatcher-local.sh

# 终端 2：启动 Server (http://127.0.0.1:8000)
bash server/scripts/local/cyber-agent.sh service start

# 终端 3：启动 Web 工作台 (http://127.0.0.1:5173)
bash server/scripts/local/frontend.sh dev
```

### 2. 本地 Docker Compose 环境

下方构建清单只覆盖基础服务，未包含 [`dast-project-browser` 配置](./deploy/local/dispatcher.yaml)引用的独立浏览器镜像。基础服务启动成功不能证明该配置可用。

在仓库根目录构建本地 Server、Dispatcher 与 DAST Worker 镜像：

```bash
docker build -f deploy/images/server.Dockerfile -t cyber-agent:local .
docker build -f dispatcher/Dockerfile -t agent-dispatcher:local .
bash container/dast/build.sh
```

配置好 `deploy/local/server.env`、`deploy/local/dispatcher.env` 与 `deploy/local/gateway-identity.token`，并在 `deploy/local/.env` 或当前 Shell 中提供 `MYSQL_PASSWORD`、`MYSQL_ROOT_PASSWORD` 和 `CA_GATEWAY_IDENTITY_DISPATCHER_URL`，然后一键拉起 MySQL、Server、Dispatcher 与录制网关：

```bash
make up
```

**部署与镜像构建说明：**
- **上游默认镜像构建与可选镜像源**：各 Dockerfile 默认直连上游官方源；在受限网络环境中，可按需通过 `--build-arg` 传入 `APT_MIRROR`、`NPM_REGISTRY`、`PIP_INDEX_URL`、`UV_DEFAULT_INDEX` 和 `PLAYWRIGHT_DOWNLOAD_HOST`。
- **出口审计标记**　`CA_EGRESS_UA_MARKER` 未设置或留空时，网关使用默认值 `CyberAgent`。仓库中的 Compose 文件未从宿主机传入该变量。
- **测试账号邮箱接入**：启用只读验证码/激活链接拉取技能（`dast-ops-mail-inbox`）时，在 Dispatcher 的 DAST 环境中配置 `DAST_MAILBOX_IMAP_HOST`（及 `DAST_MAILBOX_IMAP_USER`、`DAST_MAILBOX_IMAP_PASSWORD`）。

### 3. CLI 快速参考（`cyber-agent`）

在 `server/` 目录下通过 `uv run cyber-agent <group> ...` 调用统一 CLI（支持 `--url`、`--dispatcher-url`、`--admin-token-env`、`--json` 与 `--yaml`）：

```bash
cyber-agent doctor --deep                          # 诊断 Server、Dispatcher、运行时 profile、模型与故障
cyber-agent service status                         # 管理本地脚本（start|stop|status）或 Compose 栈（up|down）
cyber-agent project list                           # 创建、暂停、恢复、结项及配置 DAST 项目
cyber-agent watch <pid> --follow                   # 实时跟踪项目状态、HITL 队列与 Run 轨迹
cyber-agent graph telemetry <pid>                  # 查看 FGS 事实图、原语、假设、OOB 与遥测预算
cyber-agent asset coverage <pid>                   # 查看项目资产、覆盖率、范围、全局台账与拦截规则
cyber-agent finding list <pid>                     # 查看、人工复核、复测或导出安全发现
cyber-agent traffic search <pid> --host <host>     # 检索与查看项目录制的原始 HTTP 流量
cyber-agent hitl approvals <pid>                   # 处理审批请求、人工提问与登录接管
cyber-agent report status <pid>                    # 查看报告模板、生成、监控、取消或导出报告
cyber-agent model stages get                       # 查看模型目录、租约、故障与阶段路由配置
cyber-agent skill list                             # 本地治理 container/dast/skills/（list、lint、eval）
```

### 4. 独立离线报告阅读器

无需启动后端服务即可在浏览器中查看导出的 Markdown 报告：

```bash
cd web/report-viewer
npm ci
npm run build
npm run preview
```

打开终端显示的本机地址并选择本地 UTF-8 Markdown 或 TXT 报告（最大 12 MiB）。阅读器完全在本地运行，不上传文档，也不加载外部图片。

---

## 目录结构

```text
.
├── server/                     # CyberA Server（Python 包：cyber_agent）
├── dispatcher/                 # Agent Dispatcher（Python 包：agent_dispatcher）
├── web/                        # React 工作台与独立 report-viewer
├── packages/
│   └── dispatcher-contracts/   # 跨服务共享协议唯一事实来源
├── container/                  # Worker 镜像构建文件、透明出口工具与 DAST 技能集
├── deploy/                     # 本地 Compose 栈、Server 镜像与录制出口网关
├── docs/                       # 系统架构、运行时机制与五阶段产品路线图（英文）
├── assets/                     # Logo 与静态资源
├── Makefile                    # 根目录统一安装、测试、构建与部署入口
├── LICENSE                     # MIT 开源协议
├── README.md                   # 英文版 README
├── README.zh.md                # 中文版 README
├── CHANGELOG.md                # 版本变更记录
├── SECURITY.md                 # 安全策略与授权测试合规边界
└── CONTRIBUTING.md             # 贡献指南
```

---

## 开发与测试

在仓库根目录运行全部离线门禁检查（代码规范、单元测试、共享协议测试、前端类型检查、Vitest 与报告阅读器验证）：

```bash
make check
```

常用分模块命令：

```bash
make check-server        # Server ruff、pytest、共享协议与前端检查
make check-dispatcher    # Dispatcher ruff、pytest 与浏览器服务 Node 测试
make check-web           # 工作台 TypeScript 类型检查与 Vitest 测试
make check-viewer        # 离线报告阅读器测试与生产构建
make build-web           # 构建工作台生产静态资源
```

数据库 Schema 与 MySQL 验证命令：

```bash
# 离线静态 DDL 一致性检查（无需 Docker）
bash server/scripts/check/check-mysql-schema.sh

# 完整 MySQL 集成门禁（需安装 Docker 与 mysql:5.7 镜像）
bash server/scripts/check/check-mysql.sh
bash dispatcher/scripts/check/check-mysql.sh
```

DAST 技能规范与评测用例检查（15 个标准化技能，15/15 `evals/cases.json` 覆盖）：

```bash
cd server
uv run cyber-agent skill lint --strict
uv run cyber-agent skill eval
```

---

## 技术文档

- [系统架构（`docs/architecture.md`）](./docs/architecture.md) — FGS 黑板模型、Planner/Executor 协作循环、因果热度投影与第一阶段 DAST 子系统。
- [运行时 Harness（`docs/runtime-harness.md`）](./docs/runtime-harness.md) — Server–Dispatcher–Worker 完整生命周期、预算管理、回调投递与故障恢复机制。
- [产品路线图（`docs/roadmap.md`）](./docs/roadmap.md) — 从第一阶段完整 DAST 到 PoC 验证、SAST、灰盒融合及安全生态集成的五阶段规划。
- 模块文档：[`server/README.md`](./server/README.md) · [`dispatcher/README.md`](./dispatcher/README.md) · [`web/README.md`](./web/README.md)

---

## 安全与授权使用

CyberA 仅限用于**获得明确书面授权的安全测试与防御验证**，严禁对未授权目标执行扫描或探测。安全隔离边界与漏洞披露流程请参阅 [SECURITY.md](./SECURITY.md)。

---

## 参与贡献与第三方声明

欢迎提交改进与修复，提交 PR 前请阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)。技能方法论参考与第三方声明详见 [`container/dast/skills/NOTICE.md`](./container/dast/skills/NOTICE.md)。

---

## 开源协议

CyberA 采用 [MIT 协议](./LICENSE) 开源发布。
