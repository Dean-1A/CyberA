# Contributing to CyberA

Thank you for your interest in contributing. See [`docs/roadmap.md`](./docs/roadmap.md) for current Phase 1 hardening targets and upcoming Phases 2–5 priorities before picking up larger features.

## Prerequisites

- Python 3.12+ and [uv](https://docs.astral.sh/uv/)
- Node.js 22.12+ and npm
- Docker (required only for MySQL integration gates, worker image builds, and Compose runs)

## Setup

Install dependencies for all modules from the repository root:

```bash
make install
```

Or install individual modules:

```bash
cd server && uv sync --group dev
cd dispatcher && uv sync --package agent-dispatcher --group dev
bash server/scripts/local/frontend.sh ci
cd web/report-viewer && npm ci
```

## Repository Structure

- `server/` — Business server, unified `cyber-agent` CLI (`cli.py`, `cli_app/`), FGS orchestration engine, REST API, and report storage.
- `dispatcher/` — Standalone execution control plane managing runs, LLM key leases, approvals, and Docker runtimes.
- `web/` — React workbench (`web/`) and standalone offline Markdown report reader (`web/report-viewer/`).
- `packages/dispatcher-contracts/` — Shared Pydantic request, response, and event contracts used by both `server/` and `dispatcher/`.
- `container/` — Worker container images (`base`, `dast`, `dast-android`, `shared`) and DAST skill definitions.
- `deploy/` — Local Docker Compose stack, environment templates, server Dockerfile, and egress gateway.
- `docs/` — Architecture, runtime harness, and five-stage product roadmap documentation.

## Verification Gates

Run the full offline gate before opening a pull request:

```bash
make check
```

Individual offline gates:

```bash
bash server/scripts/check/gate.sh          # Server ruff, pytest, shared contracts, web typecheck & Vitest
bash dispatcher/scripts/check/gate.sh      # Dispatcher ruff, pytest, browser service Node tests
cd web/report-viewer && npm test && npm run build
```

When modifying DAST skills under `container/dast/skills/`, also run the skill lint and eval coverage checks (and follow [`container/dast/skills/EVALS.md`](./container/dast/skills/EVALS.md) for manual behavioral replay):

```bash
cd server && uv run cyber-agent skill lint --strict && uv run cyber-agent skill eval
```

When modifying database schemas, regenerate the corresponding MySQL DDL and run the schema checks:

```bash
# Server schema (server/cyber_agent/persistence/tables/)
cd server && uv run python scripts/check/render_mysql_schema.py && bash scripts/check/check-mysql-schema.sh

# Dispatcher LLM schema tables (dispatcher/src/agent_dispatcher/persistence/)
cd dispatcher && uv run python scripts/check/render_mysql_schema.py
```

Optional Docker-backed MySQL integration gates (require Docker + `mysql:5.7`):

```bash
bash server/scripts/check/check-mysql.sh
bash dispatcher/scripts/check/check-mysql.sh
```

## Coding Standards

- Follow Ruff lint rules configured in `server/pyproject.toml` and `dispatcher/pyproject.toml`.
- Keep shared protocol models strictly in `packages/dispatcher-contracts/`; do not import business models into `dispatcher/`.
- Keep built-in report profiles under `server/cyber_agent/reports/profiles/` strictly generic (`project-summary`, `src-generic`); engagement- or vendor-specific profiles must be kept outside Git and loaded via `CYBER_AGENT_REPORT_PROFILES_DIR`.
- Write clear, concise English documentation and commit messages.
- Never commit `.env` files, tokens, or real engagement data.
