# Product Roadmap

CyberA is released iteratively on a shared **Fact-Goal-Step (FGS)** blackboard and standalone execution harness. **Phase 1 delivers a complete, self-hosted DAST platform today**, and Phases 2–5 extend the same orchestration engine across the full application security lifecycle—from autonomous PoC verification and static code auditing to grey-box fusion and CI/CD ecosystem integration.

```mermaid
flowchart LR
    P1["Phase 1: Complete DAST<br/>Current Release"] --> P2["Phase 2: PoC Verification<br/>& Retesting"]
    P2 --> P3["Phase 3: SAST &<br/>Code Auditing"]
    P3 --> P4["Phase 4: Grey-Box Fusion<br/>SAST x DAST x PoC"]
    P4 --> P5["Phase 5: AppSec Ecosystem<br/>& Extensibility"]
```

## Phase 1 — Complete DAST (Current Release)

Phase 1 focuses on making autonomous dynamic security testing reliable, verifiable, and ready for self-hosted production use.

### Implemented Today

- **FGS Blackboard Orchestration & Anti-Local-Optimum Hardening**: Typed `Goal -> SubGoal -> Step -> Fact -> Finding` graph with revision-tracked planning, causal heat projection, anti-local-optimum Step ranking (`rank_claimable_steps` with wait aging, low-yield branch burn penalties, and per-SubGoal diversity), `fresh_session` resets, `update_primitive` lifecycle retirement, real DB per-run telemetry, and deterministic acceptance gates.
- **Unified CLI Control Plane (`cyber-agent`) & Minimalist Workbench**: 13-group CLI (`serve`, `service`, `doctor`, `project`, `watch`, `graph`, `asset`, `finding`, `traffic`, `hitl`, `report`, `model`, `skill`) paired with a minimalist ops console and evidence-first Finding human review & retest tracking.
- **Standardized DAST Skill Pack & Eval Governance**: 15 standardized DAST skills (`dast-app-*`, `dast-inject-*`, `dast-ops-*`, `dast-recon-*`, `dast-surface-*`) with 15/15 `evals/cases.json` packs validated by `cyber-agent skill lint --strict` and `cyber-agent skill eval`.
- **Recording Egress Gateway**: Explicit mitmproxy gateway enforcing project scope rules, injecting published test credentials on the wire, throttling noisy probes, surfacing `high_block_prefixes` telemetry, and archiving raw HTTP traffic.
- **Passive Traffic Ingestion & Signal Tagging**: Automatic endpoint normalization into parameterized assets, multi-identity response alignment, and zero-token deterministic tagging for secrets, reflections, stack traces, and misconfigurations.
- **Static Harvesting & Project Harness Kit**: Unpacking and auditing of live frontend bundles, source maps, schemas, and uploaded materials (`dast-recon-artifact-reverse`, `dast-recon-frontend-audit`), paired with a read-only project harness directory for reusing validated request-signing and crypto helpers across runs.
- **Tiered Execution (Tier-0 / Tier-1 / Tier-2)**: Deterministic Tier-0 liveness probing and read-only cross-identity authorization diffs, focused Tier-1 specialist executors, and Tier-2 hypothesis-driven planning.
- **Attack Primitive Graph & Hypothesis Tree**: Always-hot structured primitives (credentials, capability gadgets, domain object IDs, environment constraints) with reactive chain matching, `verified_targets` tracking, and `update_primitive` retirement, tracked alongside explicit hypotheses and disproof attempts.
- **HTTP/HTTPS OOB Callback Correlation**: Managed out-of-band token allocation and interaction correlation for confirming blind vulnerabilities.
- **Causal Control Contracts & Zero-History Skeptic Verifier**: Structured baseline, attacker, and control proof checks coupled with a zero-history verification pass and an `enforce` completion gate before high-impact findings are accepted.
- **Versioned Reporting & Offline Reader**: Immutable report revisions with frozen attachment manifests, generic report profiles (`project-summary`, `src-generic`, external `CYBER_AGENT_REPORT_PROFILES_DIR`), and a standalone browser-only Markdown report viewer.

### Remaining Phase 1 Hardening

- **SARIF Export**: Emit standard SARIF 2.1.0 reports alongside Markdown and ZIP bundles.
- **Built-in DNS OOB Listener**: Extend the OOB collector with native DNS callback resolution alongside HTTP/HTTPS callbacks.
- **Turnkey Deployment & Operational Polish**: Streamline single-host and Docker Compose onboarding and expand automated end-to-end replay benchmarks for DAST skills.
- **Public DAST Benchmark Suite**: Publish reproducible target scenarios and grading scripts to track detection recall, precision, and cost over time.

## Phase 2 — PoC Verification & Retesting

Turn reported findings into deterministic, executable proof that engineering teams can trust and re-run after fixes.

- **Standardized Executable PoC Artifacts**: Generate minimal, self-contained PoC bundles—HTTP replay packs, standalone scripts, and Nuclei-compatible templates—directly from verified evidence.
- **Clean-Room Autonomous Reproduction**: Enforce isolated replay of generated PoCs without access to prior agent context, eliminating false positives before findings reach triage.
- **One-Click Fix Verification (`Verify Fix`)**: Re-run accepted PoCs against updated targets and track remediation status (`open`, `fixed`, `regressed`) across releases.

## Phase 3 — SAST & Code Auditing

Bring source-code security review onto the same FGS blackboard and isolated worker runtime.

- **Code Auditing Scenarios**: Model repository exploration, dataflow tracing, and vulnerability verification as FGS goals and typed facts anchored to file paths and line ranges.
- **Hybrid Deterministic + LLM Analysis**: Orchestrate static analyzers (Semgrep, CodeQL, dependency SCA, secret scanners) inside worker sandboxes while dedicating LLM reasoning to authorization flaws, business logic, and cross-file taint chains.
- **PR & Diff-Scoped Incremental Audits**: Analyze pull request diffs and affected call paths for fast, targeted feedback on active repositories.

## Phase 4 — Grey-Box Fusion (SAST × DAST × PoC)

Combine static code understanding with live runtime testing so each signal sharpens the other.

- **Code-Guided DAST**: Feed routes, API schemas, auth middleware, and request signing or encryption logic extracted from source code directly into live DAST projects.
- **SAST-to-PoC Verification**: Validate static findings against live or sandboxed environments to prove real exploitability and filter out unreachable alert noise.
- **Root-Cause Remediation & Patch Verification**: Pair live-verified findings with exact source locations, targeted fix guidance, and automated post-patch retesting.

## Phase 5 — AppSec Ecosystem & Extensibility

Connect CyberA cleanly into developer workflows and make every layer community-extensible.

- **Native CI/CD & Security Platforms**: First-class GitHub Actions and GitLab CI workflows, PR annotations, and native ingestion into GitHub Code Scanning (SARIF) and DefectDojo.
- **Issue Trackers & Alert Sinks**: Bidirectional finding sync and notifications for Jira, GitHub Issues, Slack, Feishu, and generic webhooks.
- **Open Extension SDK & Community Benchmarks**: Documented SDKs for authoring custom Skills, MCP Tools, and FGS Scenarios, backed by an open community benchmark suite.
