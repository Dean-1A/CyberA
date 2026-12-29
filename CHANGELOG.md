# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- **Phase 1 Complete DAST Platform**: Initial open-source release of CyberA's self-hosted dynamic application security testing platform.
- **FGS Blackboard Orchestration (`server/`)**: Persistent typed Fact-Goal-Step graph with revision-tracked planning, causal heat projection, built-in risk-coverage ledger, and deterministic completion acceptance gates.
- **Standalone Execution Control Plane (`dispatcher/`)**: Isolated Docker environment management, Pi agent execution, LLM provider pools with key leases, human-in-the-loop approval mediation, and durable callback delivery.
- **Recording Egress Gateway (`deploy/`)**: Explicit mitmproxy proxy enforcing project scope rules, wire-level test identity injection, adaptive noise throttling, and raw HTTP traffic archiving.
- **Automated Perception & Analysis Pipelines**: Passive traffic ingestion with zero-token signal tagging, static frontend and archive harvesting (`dast-recon-artifact-reverse`, `dast-recon-frontend-audit`), and a reusable project-scoped Harness Kit.
- **Tiered Execution & Chaining**: Tier-0 deterministic liveness and read-only authorization diffing, Tier-1 specialist executors, Tier-2 hypothesis-driven planning, Attack Primitive Graph with reactive chain matching, and HTTP/HTTPS OOB callback correlation.
- **Adversarial Evidence Verification**: Causal Control Contracts and an isolated Skeptic Verifier pass for confirming high-impact vulnerability claims.
- **Web Workbench & Offline Report Viewer (`web/`)**: React workbench for investigation graphs, trajectories, approvals, asset ledgers, model configuration, and versioned reports, paired with a standalone offline Markdown report reader.
- **Unified CLI Control Plane (`cyber-agent`) & Read-Only Ops APIs**: Added 13 CLI command groups (`serve`, `service`, `doctor`, `project`, `watch`, `graph`, `asset`, `finding`, `traffic`, `hitl`, `report`, `model`, `skill`) backed by new read-only Server endpoints (`/api/projects/{id}/traffic`, `/api/projects/{id}/traffic/{tid}`, `/api/projects/{id}/telemetry`).
- **Finding Human-Review & Stage Budget Rollout Controls**: Added evidence-first human review workflow for findings (CLI `finding review` and Web UI) and the `启用阶段预算` (`agent_runtime.enabled`) switch in `/settings/models`.
- **Skill Governance & Complete Eval Packs**: Added `evals/cases.json` across all 15 standardized DAST skills (15/15 passing coverage policy) along with `cyber-agent skill list`, `cyber-agent skill lint --strict`, and `cyber-agent skill eval`.
- **Configurable Egress & Mailbox Hooks**: Added `CA_EGRESS_UA_MARKER` for configurable egress gateway User-Agent marking and `DAST_MAILBOX_IMAP_HOST` for configurable read-only test mailbox integration.

### Changed

- **Minimalist Web Workbench & Report Viewer Rebrand**: Refactored the Web UI into a minimalist ops console (pure white + Tencent Blue `#0052D9`) with a default-collapsed sidebar (`项目`, `模型与额度`), 4 project workspace tabs (`调查图`, `发现`, `资产`, `报告`), and a header-mounted `人工协同` drawer; rebranded the standalone offline reader to `CyberA · 报告阅读器` (`cyber-agent-report-viewer`).
- **FGS Anti-Local-Optimum Scheduling, Isolation & Telemetry**: Enhanced `rank_claimable_steps` with wait-time aging (+1/10 min, cap +3), low-yield branch burn penalties (-3), and per-SubGoal concurrency diversity (-2 per active sibling); added `resume_steps(fresh_session=True)`, `update_primitive` lifecycle retirement (`superseded`/`invalidated` releasing causal heat pinning) and `verified_targets`, zero-history `skeptic_verifier` isolation with an `enforce` completion gate, single-SubGoal diversity checks in saturation convergence, real DB per-run telemetry (`load_run_output_counts`) with `high_block_prefixes`, and `review_queue` surfacing in Decide context.
- **DAST Skill Taxonomy & Standardization**: Renamed and refactored all 15 DAST skills into a consistent domain taxonomy (`dast-app-*`, `dast-inject-*`, `dast-ops-*`, `dast-recon-*`, `dast-surface-*`).
- **Upstream-Default Dockerfiles**: Switched Dockerfiles to upstream package registries by default with optional mirror build args (`APT_MIRROR`, `NPM_REGISTRY`, `PIP_INDEX_URL`, `UV_DEFAULT_INDEX`, `PLAYWRIGHT_DOWNLOAD_HOST`).

### Removed

- **Engagement-Specific Report Profile & Fixtures**: Removed a project-specific report profile and its test fixtures. The built-in profiles are `project-summary` and `src-generic`. External profiles remain available through `CYBER_AGENT_REPORT_PROFILES_DIR`.
