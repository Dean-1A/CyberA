# CyberA Web

`web/` contains two React applications built with TypeScript and Vite:

1. **Workbench (`web/`)** — Minimalist operations console paired with the `cyber-agent` CLI, focused on high-signal visual inspection of FGS investigation graphs, evidence-backed findings (with human review), assets & coverage, human-in-the-loop queues, model/budget settings, and versioned reports.
2. **Standalone Report Viewer (`web/report-viewer/`)** — Offline browser reader (`CyberA · 报告阅读器`) for local Markdown and TXT reports without any backend dependency.

## UI Structure

- **Visual Theme**: Pure white canvas with Tencent Blue (`#0052D9`) primary accents and zero-motion dense operational layouts.
- **Navigation Shell**: Slim collapsible sidebar (collapsed by default) exposing two top-level views:
  - `项目` (`/`) — Project list and creation
  - `模型与额度` (`/settings/models`) — Stage model routing, provider bindings, and the `启用阶段预算` (`agent_runtime.enabled`) rollout switch
- **Project Workspace (`/projects/:id/:view`)**: Four focused tabs plus a header-mounted Human-in-the-Loop drawer:
  - `调查图` (`investigation`) — FGS graph, heat projection, step inspector, hints, and live run trajectories
  - `发现` (`findings`) — Evidence-first findings workbench with human review decisions and retest tracking
  - `资产` (`assets` / `coverage` / `topology`) — Project assets, risk coverage, and asset topology graph
  - `报告` (`report`) — Versioned report previews, collapsible generation options, and frozen ZIP bundle exports
  - `人工协同` (header drawer & `/projects/:id/approvals`) — Outbound approval queue, operator questions, and runtime login assistance
- **Login Takeover (`/login-browser/:sessionId`)**: Standalone browser session page for operator authentication and identity publication.

## Workbench

The workbench requires Node.js 22.12+ and npm. Run the commands below directly or use [`../server/scripts/local/frontend.sh`](../server/scripts/local/frontend.sh).

```bash
npm ci
npm run dev                   # http://127.0.0.1:5173 (proxies API requests to :8000)
npm run check                 # TypeScript typecheck + Vitest unit suite
npm run build                 # Production bundle written to web/dist/
npm run test:browser:install  # Install Playwright Chromium once before browser tests
npm run test:browser          # Playwright browser regression suite
```

Set `CYBER_AGENT_DEV_API` to override the Vite dev API proxy target (defaults to `http://127.0.0.1:8000`). Running `make build-web` from the repository root builds the production bundle and writes bundled third-party license notices to `web/dist/licenses/THIRD_PARTY_LICENSES.txt`.

## Standalone Report Viewer

```bash
cd report-viewer
npm ci
npm test
npm run build
npm run preview
```

Open the local preview URL and select any UTF-8 `.md` or `.txt` file up to 12 MiB. For exported ZIP bundles, extract the archive first and open `report.md`. The viewer performs all rendering locally and blocks external image requests.
