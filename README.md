<div align="center">

<h1>
  <img src="assets/cybera-logo.svg" width="84" align="middle" alt="" /><br />
  CyberA
</h1>

**Security begins where doubt meets proof, leaving only certainty.**

*An autonomous, proof-bound application security platform.*

[![Python](https://img.shields.io/badge/python-3.12%2B-3776ab)](server/pyproject.toml)
[![Node.js](https://img.shields.io/badge/node-22.12%2B-339933)](web/package.json)
[![CI](https://img.shields.io/badge/checks-offline%20gates-6b34db)](.github/workflows/ci.yml)

**English** | [简体中文](./README.zh.md)

[Quick Start](#quick-start) · [Architecture](#architecture) · [Roadmap](#roadmap) · [Repository Layout](#repository-layout) · [Development](#development--testing) · [Documentation](#documentation) · [Security](SECURITY.md)

</div>

---

CyberA is a self-hosted, multi-agent application security testing platform built on a persistent **Fact-Goal-Step (FGS)** blackboard. **The current release delivers Phase 1: Complete DAST**, providing an end-to-end dynamic testing platform while laying the shared orchestration foundation for PoC verification, SAST, and grey-box fusion. Models reason and investigate inside isolated Docker workers; deterministic platform code enforces scheduling, evidence verification, budgets, approvals, and acceptance gates.

- **Graph-driven orchestration.** Planners and executors coordinate through a shared typed graph of goals, steps, facts, primitives, hypotheses, and findings rather than passing chat summaries. Anti-local-optimum scheduling (priority aging, low-yield branch burn penalties, per-SubGoal concurrency diversity), `fresh_session` restarts, and `update_primitive` lifecycle retirement prevent stuck branches.
- **Evidence bound to traffic.** Target requests route through a recording egress gateway that enforces scope rules, injects published test credentials on the wire, and archives raw HTTP traffic for verification.
- **Strict control boundaries.** Business state lives in the Server; container lifecycle, LLM key leases, and execution attempts live in the standalone Dispatcher.
- **Human-in-the-loop safety & adversarial verification.** High-impact outbound actions pass through approval gates, token and wall-clock budgets, Causal Control Contracts, and a zero-history `skeptic_verifier` with an `enforce` completion gate.
- **CLI-first operations & minimalist workbench.** Drive full project operations from the unified 13-group `cyber-agent` CLI or inspect graphs, evidence-backed findings (with human review), assets, HITL queues, and reports in the minimalist Web Workbench, alongside a standalone offline Markdown report reader.

---

## Architecture

```mermaid
flowchart TB
    CLI["Unified CLI (cyber-agent)<br/>13 Command Groups · CLI-First Ops Control Plane"]
    UI["Web Workbench (React)<br/>4 Project Tabs · Human-in-the-Loop Drawer"]

    subgraph Server["CyberA Server (server/)"]
        API["FastAPI & Project Service"]
        COORD["RunCoordinator & FGS Scheduler"]
        VERIFY["Live Tools & Acceptance Gates"]
        SDB[("Business DB<br/>Projects · Graph · Reports")]
        API --> COORD
        COORD <--> SDB
        VERIFY <--> SDB
    end

    subgraph Dispatcher["Agent Dispatcher (dispatcher/)"]
        RUNS["RunService & Daemon<br/>Queues · Attempts · Key Leases"]
        EXEC["RunExecutor & Outbox"]
        DDB[("Execution DB<br/>Runs · Attempts · Events")]
        RUNS --> EXEC
        RUNS <--> DDB
    end

    subgraph Sandbox["Isolated Docker Workers & Egress"]
        WORKER["Pi Worker Container<br/>15 DAST Skills · Browser · Result Tool"]
        GW["Egress Gateway (mitmproxy)<br/>Scope · Identity Injection · Traffic Archive"]
        WORKER --> GW
    end

    CLI <--> API
    UI <--> API
    COORD --> RUNS
    EXEC --> WORKER
    WORKER -->|"Live Tools & Callbacks"| VERIFY
    GW -.->|"Recorded Evidence"| VERIFY
```

| Component | Path | Responsibility |
| --- | --- | --- |
| **Unified CLI (`cyber-agent`)** | [`server/cyber_agent/cli_app/`](./server/cyber_agent/cli_app/) | CLI-first operations control plane with 13 command groups (`serve`, `service`, `doctor`, `project`, `watch`, `graph`, `asset`, `finding`, `traffic`, `hitl`, `report`, `model`, `skill`). |
| **Server** | [`server/`](./server/) | FGS planner/executor orchestration, anti-local-optimum scheduling, project lifecycle, asset ledger, evidence verification, report storage, and REST API. |
| **Dispatcher** | [`dispatcher/`](./dispatcher/) | Standalone execution control plane owning Docker environments, Pi agent runs, LLM key leases, approvals, and durable callbacks. |
| **Web Workbench** | [`web/`](./web/) | Minimalist ops console (pure white + Tencent Blue `#0052D9`) with a default-collapsed 176px/56px sidebar (`Projects`, `Models & Quotas`), 4 project workspace tabs (`Investigation Graph`, `Findings`, `Assets`, `Reports`), and a header-mounted Human-in-the-Loop drawer. Includes the offline [`report-viewer`](./web/report-viewer/). |
| **Shared Contracts** | [`packages/dispatcher-contracts/`](./packages/dispatcher-contracts/) | Shared Pydantic request, response, capacity, and event models used by both Server and Dispatcher. |
| **Worker Containers** | [`container/`](./container/) | Base, DAST, and Android worker Dockerfiles, transparent egress tooling, and 15 standardized DAST skills with eval packs. |
| **Deployment Stack** | [`deploy/`](./deploy/) | Local Docker Compose stack, environment templates, Server Dockerfile, and recording egress gateway addons. |

---

## Roadmap

CyberA expands across five stages on the same FGS blackboard and execution harness. See [`docs/roadmap.md`](./docs/roadmap.md) for the full plan.

| Stage | Focus | Status |
| --- | --- | --- |
| **Phase 1: Complete DAST** | End-to-end self-hosted DAST with passive ingestion, static harvesting, Tier-0/1/2 execution, OOB HTTP/HTTPS callbacks, and Skeptic Verification | Current release (hardening in progress) |
| **Phase 2: PoC Verification & Retesting** | Executable PoC bundles, clean-room autonomous replay, and one-click `Verify Fix` regression tracking | Planned |
| **Phase 3: SAST & Code Auditing** | Source-code auditing scenarios combining Semgrep/CodeQL/SCA tools with LLM reasoning and PR diff audits | Planned |
| **Phase 4: Grey-Box Fusion** | Code-guided DAST, live SAST-to-PoC verification, and root-cause remediation with automated patch checks | Planned |
| **Phase 5: AppSec Ecosystem & Extensibility** | CI/CD workflows, SARIF/DefectDojo/tracker integrations, and an open Skill, MCP Tool, and Scenario SDK | Planned |

---

## Quick Start

### Prerequisites

- **Python 3.12+** and [uv](https://docs.astral.sh/uv/)
- **Node.js 22.12+** and npm
- **MySQL 5.7.8+** (or Docker for the local Compose stack and MySQL integration tests)

### 1. Local Development

Install dependencies across all modules from the repository root:

```bash
make install
```

Initialize fresh MySQL schemas using [`server/sql/mysql_schema.sql`](./server/sql/mysql_schema.sql) and [`dispatcher/sql/mysql_schema.sql`](./dispatcher/sql/mysql_schema.sql) (SQLite also works for single-process local Dispatcher runs).

The [Server](./deploy/local/server.env.example) and [Dispatcher](./deploy/local/dispatcher.env.example) templates describe the Compose network. Keep host-specific settings in `server/.env.local` and `dispatcher/.env.local`. The Server listens on port `8000` by default on the host. The example callback URL uses port `8080` inside Compose. Replacing only the hostname leaves the Compose port in place.

Before creating a DAST project:
1. Set `CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE` in `server/.env.local` (empty values refuse DAST project creation).
2. Open `/settings/models` in the Web Workbench and configure the `reason` and `explore` model pools.

Start the services in separate terminals:

```bash
# Terminal 1: Start Dispatcher (http://127.0.0.1:8090)
bash server/scripts/local/dispatcher-local.sh

# Terminal 2: Start Server (http://127.0.0.1:8000)
bash server/scripts/local/cyber-agent.sh service start

# Terminal 3: Start Web Workbench (http://127.0.0.1:5173)
bash server/scripts/local/frontend.sh dev
```

### 2. Local Docker Compose Stack

The build list below covers the base stack. It omits the separate browser image referenced by the [`dast-project-browser` profile](./deploy/local/dispatcher.yaml). Starting the stack alone does not verify that profile.

Build the local Server, Dispatcher, and DAST worker images from the repository root:

```bash
docker build -f deploy/images/server.Dockerfile -t cyber-agent:local .
docker build -f dispatcher/Dockerfile -t agent-dispatcher:local .
bash container/dast/build.sh
```

Create `deploy/local/server.env`, `deploy/local/dispatcher.env`, and `deploy/local/gateway-identity.token`, and provide `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, and `CA_GATEWAY_IDENTITY_DISPATCHER_URL` (in `deploy/local/.env` or your environment). Then start MySQL, Server, Dispatcher, and the recording Egress Gateway together:

```bash
make up
```

**Deployment & Build Notes:**
- **Upstream-default image builds & optional mirrors**: Dockerfiles default to upstream package registries. In restricted networks, pass optional `--build-arg` overrides as needed: `APT_MIRROR`, `NPM_REGISTRY`, `PIP_INDEX_URL`, `UV_DEFAULT_INDEX`, and `PLAYWRIGHT_DOWNLOAD_HOST`.
- **Egress audit marker** — The gateway defaults to `CyberAgent` when `CA_EGRESS_UA_MARKER` is unset or blank. The bundled Compose file does not forward this variable from the host.
- **Test-account mailbox integration**: Set `DAST_MAILBOX_IMAP_HOST` (along with `DAST_MAILBOX_IMAP_USER` and `DAST_MAILBOX_IMAP_PASSWORD`) in Dispatcher's DAST environment when enabling read-only OTP/verification-link inspection (`dast-ops-mail-inbox`).

### 3. CLI Quick Reference (`cyber-agent`)

Run the unified CLI via `cd server && uv run cyber-agent <group> ...` (supports `--url`, `--dispatcher-url`, `--admin-token-env`, `--json`, and `--yaml`):

```bash
cyber-agent doctor --deep                          # Check Server, Dispatcher, profiles, models, and faults
cyber-agent service status                         # Manage local scripts (start|stop|status) or Compose (up|down)
cyber-agent project list                           # Create, pause, resume, finalize, or configure DAST projects
cyber-agent watch <pid> --follow                   # Follow project status, HITL queues, and run trajectories
cyber-agent graph telemetry <pid>                  # Inspect FGS graph, primitives, hypotheses, OOB, and telemetry
cyber-agent asset coverage <pid>                   # Inspect project assets, coverage, scopes, ledger, and rules
cyber-agent finding list <pid>                     # Inspect, human-review, retest, or export security findings
cyber-agent traffic search <pid> --host <host>     # Search and inspect recorded project HTTP traffic
cyber-agent hitl approvals <pid>                   # Handle approvals, operator questions, and login takeover
cyber-agent report status <pid>                    # List profiles, generate, monitor, cancel, or export reports
cyber-agent model stages get                       # Inspect models, leases, faults, and stage routing
cyber-agent skill list                             # Local governance (list, lint, eval) for container/dast/skills/
```

### 4. Standalone Offline Report Viewer

To inspect exported Markdown reports locally without starting backend services:

```bash
cd web/report-viewer
npm ci
npm run build
npm run preview
```

Open the local URL shown in the terminal and load any UTF-8 Markdown or TXT report (up to 12 MiB). The viewer runs entirely in the browser and never uploads files or fetches external images.

---

## Repository Layout

```text
.
├── server/                     # CyberA Server (Python package: cyber_agent)
├── dispatcher/                 # Agent Dispatcher (Python package: agent_dispatcher)
├── web/                        # React Workbench + standalone report-viewer
├── packages/
│   └── dispatcher-contracts/   # Single source of truth for cross-service schemas
├── container/                  # Worker Dockerfiles, egress helpers, and DAST skills
├── deploy/                     # Local Compose stack, Server image, and egress gateway
├── docs/                       # Architecture, runtime harness, and 5-stage roadmap
├── assets/                     # Logo and brand assets
├── Makefile                    # Unified root install, test, build, and stack commands
├── LICENSE                     # MIT License
├── README.md                   # English README
├── README.zh.md                # Chinese README
├── CHANGELOG.md                # Release history
├── SECURITY.md                 # Security policy and authorized-use rules
└── CONTRIBUTING.md             # Contributor guide
```

---

## Development & Testing

Run all offline verification gates (linting, unit tests, shared contract tests, frontend typechecks, Vitest, and report-viewer checks) from the repository root:

```bash
make check
```

Common module-level commands:

```bash
make check-server        # Server ruff, pytest, shared contracts, and web check
make check-dispatcher    # Dispatcher ruff, pytest, and browser service Node tests
make check-web           # Workbench TypeScript check and Vitest suite
make check-viewer        # Report viewer Vitest suite and production build
make build-web           # Build workbench production bundle
```

Database schema checks:

```bash
# Offline static DDL consistency check (no Docker required)
bash server/scripts/check/check-mysql-schema.sh

# Full MySQL integration gates (require Docker + mysql:5.7)
bash server/scripts/check/check-mysql.sh
bash dispatcher/scripts/check/check-mysql.sh
```

DAST skill governance checks (15 standardized skills, 15/15 `evals/cases.json` packs):

```bash
cd server
uv run cyber-agent skill lint --strict
uv run cyber-agent skill eval
```

---

## Documentation

- [Architecture (`docs/architecture.md`)](./docs/architecture.md) — FGS blackboard model, planner/executor loop, causal heat projection, and Phase 1 DAST subsystems.
- [Runtime Harness (`docs/runtime-harness.md`)](./docs/runtime-harness.md) — Server–Dispatcher–Worker execution lifecycle, budgets, callbacks, and failure recovery.
- [Roadmap (`docs/roadmap.md`)](./docs/roadmap.md) — Five-stage product roadmap from Phase 1 Complete DAST through PoC verification, SAST, Grey-Box Fusion, and AppSec ecosystem integrations.
- Module guides: [`server/README.md`](./server/README.md) · [`dispatcher/README.md`](./dispatcher/README.md) · [`web/README.md`](./web/README.md)

---

## Security & Authorized Use

CyberA is intended strictly for **authorized security testing and defensive validation**. Do not run scans or probes against systems without explicit written permission. See [SECURITY.md](./SECURITY.md) for deployment isolation boundaries and vulnerability reporting instructions.

---

## Contributing & Notices

Contributions are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request. Third-party methodology references and skill notices are documented in [`container/dast/skills/NOTICE.md`](./container/dast/skills/NOTICE.md).

---

## License

CyberA is released under the [MIT License](./LICENSE).
