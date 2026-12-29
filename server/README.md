# CyberA Server

`server/` hosts the CyberA business server (`cyber_agent`), powering **Phase 1: Complete DAST**. It owns FGS investigation orchestration, project lifecycle management, passive traffic ingestion, asset and risk-coverage ledgers, evidence verification, report archiving, and the REST API serving [`../web/`](../web/).

Execution environments, LLM key leases, and Docker containers are managed by [`../dispatcher/`](../dispatcher/). Shared wire schemas live in [`../packages/dispatcher-contracts/`](../packages/dispatcher-contracts/).

## Local Development

Local development requires Python 3.12+, [uv](https://docs.astral.sh/uv/), and MySQL 5.7.8+. Keep real credentials outside Git in `server/.env.local`. The [example](../deploy/local/server.env.example) uses Compose hostnames. See the [local development notes](../README.md#1-local-development) for the host and container port differences.

```bash
uv sync --group dev
bash scripts/local/cyber-agent.sh service start   # supports start | status | stop | run
```

Before creating a DAST project:
1. Start Dispatcher (`bash scripts/local/dispatcher-local.sh`).
2. Set `CYBER_AGENT_PROJECT_BROWSER_RUNTIME_PROFILE` in `server/.env.local` (required for DAST project creation).
3. Configure the `reason` and `explore` model pools at `/settings/models`.

Workbench routes:
- `/` — Project overview
- `/projects/:id/:view` — Up to four project tabs, depending on project capabilities. Investigation Graph (`investigation`), Findings (`findings`), Assets (`assets`, `coverage`, `topology`), and Reports (`report`).
- `/projects/:id/approvals` — Direct link to the Human-in-the-Loop view, also available from the project header drawer.
- `/settings/models` — Stage model pools, provider bindings, and `agent_runtime.enabled` rollout toggle
- `/login-browser/:sessionId` — Standalone browser takeover page for operator login and identity publication

## CLI Control Plane (`cyber-agent`)

`server/` ships a CLI-first operations control plane exposed as `cyber-agent` (entrypoint `cyber_agent.cli:main`, implementation under `cyber_agent/cli_app/`) with 13 command groups:

| Group | Responsibility |
| --- | --- |
| `serve` | Run the MySQL-backed CyberA Server (`--host`, `--port`). |
| `service` | Manage local server scripts (`start`, `stop`, `status`) or the Docker Compose stack (`up`, `down`). |
| `doctor` | Check Server, Dispatcher, runtime profiles, admin status, and local env (`--deep` checks models & faults). |
| `project` | List, create, inspect, rename, pause, resume, recover, finalize, reopen, delete, and configure projects (`settings`, `capabilities`, `policy`). |
| `watch` | Poll project progress, HITL queues, and tail run events (`--follow`, `--run`, `--interval`). |
| `graph` | Inspect FGS state (`show`, `export`, `hint`, `goal`, `step`, `primitive`, `hypothesis`, `signal`, `harness`, `oob`, `review-queue`, `telemetry`). |
| `asset` | Inspect project assets, coverage, scope overrides, global/bucket ledger, and intercept rules. |
| `finding` | List, inspect, human-review (`review`), record retest status (`retest`), and export findings. |
| `traffic` | Search and inspect recorded project HTTP traffic (`search`, `get`). |
| `hitl` | Manage approvals (`approvals`, `approve`, `deny`), operator questions (`questions`, `answer`, `cancel-question`), and runtime login assistance (`login`). |
| `report` | List profiles (`profiles`), generate, monitor (`status`), cancel, and export reports. |
| `model` | Inspect models, leases, admin registry status/config, binding faults, and stage routing. |
| `skill` | Local governance for `container/dast/skills/` (`list`, `lint [--strict]`, `eval`). |

Common invocations (global flags: `--url`, `--dispatcher-url`, `--admin-token-env`, `--timeout`, `--json`, `--yaml`):

```bash
uv run cyber-agent doctor --deep
uv run cyber-agent project list --json
uv run cyber-agent watch <pid> --follow
uv run cyber-agent graph telemetry <pid>
uv run cyber-agent traffic search <pid> --host example.test --status-min 200 --status-max 299
uv run cyber-agent finding review <pid> <finding_id> --status confirmed
uv run cyber-agent skill lint --strict && uv run cyber-agent skill eval
```

Read-only ops API endpoints added in `cyber_agent/api/routes/cli_ops.py`:
- `GET /api/projects/{id}/traffic` — Filterable search over recorded project HTTP exchanges.
- `GET /api/projects/{id}/traffic/{tid}` — Full request/response detail for one archived exchange.
- `GET /api/projects/{id}/telemetry` — Aggregated token/wall-clock budget, per-run DB output counts, low-yield branch efficiency, and gateway `high_block_prefixes`.

## Database Schema

[`sql/mysql_schema.sql`](./sql/mysql_schema.sql) is generated from SQLAlchemy metadata via `uv run python scripts/check/render_mysql_schema.py` and targets fresh empty databases only. The server validates schema compatibility on startup without executing DDL migrations.

When sharing a MySQL instance across environments, set matching namespace values (`CYBER_AGENT_NAMESPACE` and `DISPATCHER_NAMESPACE`).

## Budgets, Runtime Settings & Report Profiles

- **Stage runtime budgets (`agent_runtime.enabled`)**: Per-stage turn and wall-clock budgets (`reason`, `explore`, `conclude`), `debounce_seconds`, `min_reason_interval_seconds`, and per-scenario `project_timeout_seconds` are governed by `AgentRuntimeSettings`. `agent_runtime.enabled` defaults to `False` as an explicit rollout toggle (configurable via `/settings/models` or API) and requires Dispatcher worker profiles advertising both `agent_budget_worker_profiles` and `live_tools_worker_profiles` capabilities before enabling.
- **Token and wall-clock budgets**: Reaching a project's token budget pauses the project while preserving graph progress so it can be resumed after adjusting limits; exceeding the wall-clock limit ends the project as `timed_out`.
- **Report versions & generic profiles**: The report view displays the latest complete published revision, keeps incomplete drafts separate, and exports ZIP archives matching the selected revision's frozen manifest and statistics. Built-in report profiles are strictly generic (`project-summary`, `src-generic`); load custom deployment-specific profiles externally by setting `CYBER_AGENT_REPORT_PROFILES_DIR`.

## Standalone Report Storage

To use only the local report archiving module without the full workbench:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-reports.txt
python -m pytest -q tests/unit/test_report_storage.py tests/unit/test_report_artifacts.py
```

By default archives are stored under `data/` (override with `CYBER_AGENT_DATA_DIR`), keeping the 5 most recent published revisions per project.

## Verification

```bash
bash scripts/check/gate.sh                 # Offline gate: ruff, pytest, contracts, web check
bash scripts/check/check-mysql-schema.sh   # Offline static DDL consistency check
bash scripts/check/check-mysql.sh          # Disposable MySQL 5.7 container gate (requires Docker)
bash scripts/local/build-wheels.sh         # Build server and contracts wheels
uv run cyber-agent skill lint --strict     # Validate all 15 DAST skills (frontmatter, links, eval schemas)
uv run cyber-agent skill eval              # Verify 15/15 evals/cases.json coverage policy
```

## Directory Layout

- `cyber_agent/` — Server source (`api/`, `cli.py`, `cli_app/`, `core/`, `persistence/`, `reports/`, `scenarios/investigation/`, `security/`).
- `sql/` — Generated MySQL 5.7 schema.
- `scripts/local/` & `scripts/check/` — Local service wrappers and verification scripts.
- `tests/` — Unit, deployment contract, packaging, and MySQL integration tests.
