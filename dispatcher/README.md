# Agent Dispatcher

`dispatcher/` is the standalone execution control plane shared by scenario servers. Business servers create immutable Agent Runs over HTTP; Dispatcher persists attempts and events, manages Docker environments, runs the Pi worker, enforces outbound approval gates, and reliably delivers final results through a durable callback outbox.

Dispatcher never imports scenario models or connects to business databases. Shared HTTP models live in [`../packages/dispatcher-contracts/`](../packages/dispatcher-contracts/).

## Source Layout

The package under `src/agent_dispatcher/` is organized by runtime capability:

- `runs/` — Run state machine, admission (`admission.py`), row-locked transitions (`rows.py`), read projections (`reads.py`), execution (`executor.py`), and background daemon (`daemon.py`).
- `llm/` — Model routing, provider pool, capacity calculation, and key lease lifecycle (`leases.py`).
- `agents/` — Pi driver adapter behind the agent driver interface.
- `runtimes/` — Environment runtime contract and Docker implementation.
- `sandbox_tools/` — Agent-neutral utilities injected into worker containers, including the Result Tool server.
- `approvals/`, `callbacks/`, `api/` — Approval mediation, durable callback outbox/delivery, and FastAPI routes.
- `persistence/` — Database lifecycle and SQLAlchemy table metadata.

Tests live under `tests/unit/`, `tests/fixtures/`, `tests/integration/` (MySQL), and `tests/docker/` (opt-in container smokes).

## Local Development

Create `dispatcher/.env.local` from [`../deploy/local/dispatcher.env.example`](../deploy/local/dispatcher.env.example) and keep real tokens outside Git. Set `DISPATCHER_GATEWAY_IDENTITY_TOKEN` to a secret of at least 32 characters (Dispatcher refuses to start with shorter values), and replace Docker hostnames such as `server` with `127.0.0.1` when running directly on your host. When enabling the optional read-only test mailbox skill (`dast-ops-mail-inbox`), configure `DAST_MAILBOX_IMAP_HOST` (along with `DAST_MAILBOX_IMAP_USER` and `DAST_MAILBOX_IMAP_PASSWORD`) in the Dispatcher DAST environment.

```bash
uv sync --package agent-dispatcher --group dev
bash scripts/check/gate.sh         # Offline gate: ruff, unit + contract pytest, browser service tests
bash scripts/check/check-mysql.sh  # Disposable MySQL 5.7 integration gate
```

Start a local instance:

```bash
set -a; source .env.local; set +a
uv run --package agent-dispatcher agent-dispatcher \
  --config ../deploy/local/dispatcher.yaml \
  --host 127.0.0.1 --port 8090
```

SQLite works for single-process local runs. Production deployments use [`sql/mysql_schema.sql`](./sql/mysql_schema.sql); the service validates the schema on startup and does not run incremental DDL migrations.

## Shared Database Namespaces

Multiple environments can share one MySQL database by setting `namespace` in Dispatcher YAML (`DISPATCHER_NAMESPACE`) to match the server's `CYBER_AGENT_NAMESPACE`. Client calls must send `X-Dispatcher-Namespace`.

- Writes and scheduling (run claims, attempts, cancellation, approvals, callbacks, recovery, and containers) are strictly scoped to the configured namespace.
- Client reads span namespaces owned by the same client credential so a server can inspect historical runs. Use distinct client credentials when environments must remain read-isolated.
- Model configuration and total key quota remain global across namespaces.

## Docker Runtime Security

Dispatcher manages sibling worker containers through the host Docker socket:

- Only the trusted Dispatcher process receives `/var/run/docker.sock`.
- API requests require per-client static service tokens; bind the listener to a local or private interface.
- `RunSpec` references allowlisted runtime and worker profiles only; callers cannot specify arbitrary images, mounts, commands, or Linux capabilities.
- Managed containers carry deployment, namespace, client, environment, and spec-hash labels. Startup reconciliation adopts matching containers, removes labeled orphans with missing DB rows, and ignores containers belonging to other deployments.

## Building the Container Image

Build from the repository root so shared contracts and the 15 standardized DAST skills from [`../container/dast/skills/`](../container/dast/skills/) are included directly:

```bash
docker build -f dispatcher/Dockerfile -t agent-dispatcher:local .
```

`dispatcher/Dockerfile` defaults to upstream PyPI; pass `--build-arg PIP_INDEX_URL=<mirror-url>` if building behind a private or regional mirror. (Worker images under [`../container/`](../container/) similarly default to upstream registries and support optional `APT_MIRROR`, `NPM_REGISTRY`, and `PLAYWRIGHT_DOWNLOAD_HOST` build args.)

## Core HTTP Endpoints

```text
GET  /health
GET  /v1/capabilities
GET  /v1/llm/capacity
POST /v1/runs
POST /v1/runs/query
POST /v1/runs/resume-check
POST /v1/runs/event-window
POST /v1/runs/event-search
GET  /v1/runs/{id}
POST /v1/runs/{id}/cancel
GET  /v1/runs/{id}/events
GET  /v1/runs/{id}/report-artifact
GET  /v1/environments/{id}
POST /v1/environments/{id}/stop|destroy
```

Additional endpoint groups cover the LLM provider pool and generation (`/v1/llm/*`), project browser lifecycle and gateway identity injection (`/v1/projects/{id}/browser/*`, `/v1/gateway/identity`), and worker runtime live tools, preflight checks, and control signals (`/v1/runtime/runs/{id}/*`).

Approval endpoints are separated by credential audience: `/v1/runtime/approvals*` authenticates worker containers with a short-lived attempt capability, while `/v1/approvals*` authenticates the business server after human approver verification.
