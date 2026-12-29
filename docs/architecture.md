# FGS Architecture: Blackboard Orchestration for Long-Horizon Security Investigations

**FGS (Fact-Goal-Step)** is the orchestration kernel of CyberA. Instead of coordinating multiple agents through free-form chat, all roles read from and write to a single persistent, typed graph—a blackboard. Language models handle reasoning and investigation; deterministic platform code enforces scheduling, evidence validation, and completion acceptance.

## 1. System Overview

```mermaid
flowchart TB
    SCHED["Deterministic Scheduler (Code)<br/>Wakes Planner · Dispatches Steps · Enforces Quotas"]
    BB[("Typed Blackboard Graph<br/>Goals · SubGoals · Steps · Facts · Findings")]
    PLAN["Planner (Decide)<br/>Reads Global State · Plans & Retries · Proposes Completion"]
    EXEC1["Executor A (Sandbox)<br/>Runs One Step · Writes Facts"]
    EXEC2["Executor B (Sandbox)<br/>Runs One Step · Writes Facts"]
    GATE["Acceptance Gate (Code)<br/>Validates References · Coverage · Completion"]

    SCHED -->|"Schedule"| PLAN
    SCHED -->|"Dispatch"| EXEC1
    SCHED -->|"Dispatch"| EXEC2
    PLAN <-->|"Read View / Plan Steps"| BB
    EXEC1 -->|"Record Facts & Evidence"| BB
    EXEC2 -->|"Record Facts & Evidence"| BB
    PLAN -->|"Propose Completion"| GATE
    GATE <-->|"Verify Graph & Coverage"| BB
```

- **Blackboard** persists all investigation state. If any worker exits or crashes, previously recorded facts and progress remain intact.
- **Planner** inspects the global investigation state, decomposes work into steps, adjusts priorities, and proposes completion.
- **Executor** claims a single step, runs real tools inside an isolated container, and writes structured facts back to the graph.
- **Scheduler** is deterministic code that decides when to wake the planner, how many steps run concurrently, and when acceptance gates run.

## 2. Why a Constrained Blackboard

Security investigations cannot be encoded as static workflows because the attack surface is discovered incrementally. A classic blackboard lets independent contributors react to emerging clues, but LLM agents also hallucinate references, repeat completed work, and declare victory prematurely.

FGS adds three code-enforced constraints on top of the classic blackboard:

1. **Typed Evidence Links**: Every finding must cite recorded facts, and facts link back to the step and raw artifacts (such as captured HTTP traffic) that produced them.
2. **Code-Gated Acceptance**: Models can only *propose* completion; scenario code verifies evidence integrity, asset coverage, and unresolved gaps before accepting a terminal state.
3. **Revision-Tracked Planning**: Every external graph change increments a frontier revision, ensuring concurrent executor discoveries are never silently dropped by an in-flight planner run.

## 3. Graph Data Model

Facts and Steps grow in alternating layers: recorded facts motivate new steps, and steps produce new facts. Negative findings (for example, confirming that signature verification rejects tampered tokens) are recorded as facts so later executors do not repeat dead ends. In database tables and tool schemas, `Step` nodes map to `intent` (for example, `investigation_intents` and `finish_intent`).

```mermaid
flowchart LR
    O["Origin Material"] -->|"basis"| S1["Step 1: Map Endpoints"]
    G["Goal: Identify Exploitable Risks"] --> SG["SubGoal: Auth & Access Control"]
    SG --> S1
    SG --> S2["Step 2: Test Cross-Tenant Access"]
    S1 -->|"yields"| F1["Fact F1: /api/orders/{id} accepts numeric IDs"]
    S1 -.->|"depends_on"| S2
    F1 -->|"basis"| S2
    S2 -->|"yields"| F2["Fact F2: Account B reads Account A order"]
    F2 -->|"proves"| FD["Finding: Cross-Account IDOR"]
    FD -->|"verified by"| V["Scenario Acceptance Gate"]
```

- **Evidence edges** (`basis`, `yields`, `proves`) provide full auditability from final findings back to raw evidence.
- **Dependency edges** (`depends_on`) control execution eligibility. Step 2 cannot be claimed while Step 1 is still running, awaiting replan, or abandoned. Dependencies are restricted to existing steps within the same goal, preventing cycles.

## 4. Orchestration Loop

Each external mutation to the blackboard increments `frontier_revision`. When a Planner run starts, it snapshots the current revision (for example, revision 12). While the Planner is thinking, Executors write facts immediately as they discover them, advancing the frontier to revision 13.

```mermaid
sequenceDiagram
    participant E as Executor
    participant B as Blackboard
    participant S as Scheduler
    participant P as Planner

    P->>B: Snapshot view at revision 12
    E->>B: Write Fact F1 (frontier -> 13)
    P->>B: Commit new steps, checkpoint = 12
    S->>B: Compare frontier (13) > checkpoint (12)
    S->>P: Trigger next planning pass for revision 13
```

Because the Planner records its consumed checkpoint as its input revision (12), the Scheduler detects that revision 13 has not been processed and schedules the next planning pass automatically. Planners do not need to wait for an entire batch of workers to finish before redirecting the investigation.

Two deterministic scheduling policies keep long-horizon exploration balanced without starving parallel branches or thrashing the Planner:

- **Anti-local-optimum Step ranking (`rank_claimable_steps`)**: Claimable Steps are scored from their base priority (`1–10`) plus three deterministic adjustments:
  - **Wait-time aging**: `+1` per 10 minutes waited since creation, capped at `+3`, so lower-priority breadth work does not starve behind deep chains.
  - **Low-yield branch burn penalty**: `-3` when a Step or its SubGoal is flagged as low-yield/high-burn by runtime telemetry.
  - **Per-SubGoal concurrency diversity**: `-2` per active sibling Step running in the same SubGoal when multiple SubGoals have claimable work, spreading concurrency across attack surfaces.
- **Decide Quiet Mode wake triggers**: When `quiet_decide` is enabled and Execute work is actively running, the scheduler can hold back routine event-driven Decide passes up to a 600-second heartbeat floor (`QUIET_HEARTBEAT_SECONDS`). High-signal triggers—`hint` (human guidance), `finding` (new finding), `model_recovery` (operator recovery from model failure), and `chain_opportunity` (reactive cross-stage chain match)—always wake Decide immediately (`QUIET_WAKE_TRIGGERS`).

## 5. Division of Responsibility

| Responsibility | Owner | Rationale |
| --- | --- | --- |
| Hypothesis generation, tool selection, exploit analysis | Language Model | Requires open-ended reasoning over unfamiliar targets. |
| Scheduling, concurrency limits, browser lock arbitration | Platform Code | Must be deterministic and race-free. |
| Reference validity, deduplication, coverage checks, completion | Platform Code | Objective invariants must not rely on self-reporting. |
| Retraction and invalidation of disproven facts | Model proposes, Code propagates | Preserves history while marking downstream claims stale. |

## 6. Bounded Context via Causal Heat Projection

Long-horizon investigations accumulate far more facts than fit in a model context window. Instead of truncating purely by recency, FGS computes **causal heat** along graph reference edges:

- Active steps, recent frontier changes, active attack primitives, and any historical fact still cited by active work remain **hot** and appear verbatim in the working view.
- Inactive branches fold into compact **cold summaries** that retain node IDs so agents can read full evidence on demand.
- If a fact is retracted or superseded, heat projection flags dependent cold summaries as stale.
- Primitives can be updated via `update_primitive`: retiring a primitive to `superseded` or `invalidated` immediately releases its causal heat pinning so obsolete ancestor DAGs fold cold, while appending `verified_targets` records endpoints or identifiers already tested against that primitive to prevent repeat probing.

## 7. Step Lifecycle and Failure Isolation

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Running: Claimed by Executor
    Running --> Completed: finish_intent accepted
    Running --> AwaitingReplan: save_checkpoint accepted
    Running --> Conclude: Budget exhausted (yielded)
    Conclude --> AwaitingReplan: Handoff saved
    Running --> Pending: Retryable infrastructure failure
    AwaitingReplan --> Running: Resumed by Planner (new segment)
    AwaitingReplan --> Abandoned: Dropped by Planner
```

An Executor failure affects only its single step rather than discarding project progress. When an execution hits its turn or wall-clock budget without a terminal submission, the scheduler dispatches a short, tool-restricted `execute_conclude` run that resumes the session to save a structured handoff for the Planner.

When resuming an `awaiting_replan` Step, the Planner can pass `resume_steps(fresh_session=True)` to discard the prior model conversation history and start a clean session on the same Step—breaking out of poisoned context loops while preserving workspace files and committed blackboard facts. Verification steps dispatched with role `skeptic_verifier` likewise run with zero prior investigation history, receiving only the isolated finding claim, PoC details, baseline traffic references, and declared authorization scope (omitting prior investigation narrative and project harnesses).

## 8. Shipped Phase 1 DAST Subsystems

The Phase 1 DAST scenario builds on the FGS blackboard with seven subsystems.

- **Passive Traffic Ingestion & Signal Tagging**: Incrementally normalizes gateway-recorded HTTP traffic into parameterized endpoint assets, aligns multi-identity responses, and runs zero-token rules to flag leaked secrets, reflections, stack traces, and permissive configurations.
- **Static Harvesting & Project Harness Kit**: Unpacks live frontend bundles, source maps, API schemas, and uploaded archives (`dast-recon-artifact-reverse`, `dast-recon-frontend-audit`), and mounts validated request-signing or crypto helper scripts in a read-only project harness directory for reuse across subsequent steps.
- **Tier-0 / Tier-1 / Tier-2 Execution**: Tier-0 performs deterministic liveness checks and read-only cross-identity diffs; Tier-1 dispatches focused specialist executors with tailored context; Tier-2 drives hypothesis-based planning.
- **Attack Primitive Graph & Hypothesis Tree**: Indexes reusable primitives (`credential_or_secret`, `capability_gadget`, `domain_object_pool`, `environment_constraint`) with reactive chain matching and `update_primitive` lifecycle management (`superseded`/`invalidated` heat release and `verified_targets`), alongside explicit hypotheses that track supporting facts, disproof attempts, and confidence.
- **OOB Callback Correlation**: Allocates project- and step-bound HTTP/HTTPS callback tokens and correlates incoming interactions as verifiable evidence for blind vulnerabilities.
- **Causal Control Contracts & Zero-History Skeptic Verifier**: Enforces structured baseline, attacker, and control proof checks on findings and runs a zero-history `skeptic_verifier` verification pass before high-impact claims are accepted. When `skeptic_verifier_mode` is set to `enforce`, unresolved (pending or rejected) high/critical findings block `goal_met` completion until independently verified or withdrawn.
- **Runtime Telemetry & Review Queue Feedback**: `load_run_output_counts` aggregates real database outputs (observations, primitives, and findings) per run to compute branch efficiency and feed burn penalties; gateway `high_block_prefixes` alert Decide and Execute runs to heavily throttled or WAF-blocked path prefixes; and pending fact-correction entries from `review_queue` surface directly in Decide context so downstream claims are re-evaluated.

To track breadth alongside depth, the built-in **risk-coverage ledger** ([`risk_coverage.py`](../server/cyber_agent/scenarios/investigation/assets/risk_coverage.py)) records append-only observations per `(asset, risk_area)` pair, surfacing examined areas and remaining gaps in planning views and final reports without turning informational `risk_coverage` gaps into a hard completion gate (projects with remaining gaps conclude as `completed_with_unverified_gaps`). Separately, saturation convergence enforces a **single-SubGoal diversity check** (`_single_subgoal_diversity_gap` in [`convergence.py`](../server/cyber_agent/scenarios/investigation/convergence.py)): if the entire saturation window was spent on one SubGoal while other open SubGoals, unexplored in-scope target assets, or `needs_followup` leads remain, convergence is rejected so exploration pivots before finishing.

## 9. Scenarios and Roadmap Fit

FGS is built for investigations whose path emerges dynamically over long horizons and whose conclusions require verifiable evidence. It anchors CyberA's five-stage [Product Roadmap](./roadmap.md):

| Stage | Scenario | Role of FGS |
| --- | --- | --- |
| **Phase 1 (Shipped)** | **Complete DAST** | Discovers attack surfaces, chains cross-endpoint primitives, and verifies live vulnerabilities against recorded traffic. |
| **Phase 2 (Planned)** | **PoC Verification & Retesting** | Retains environment setup, clean-room replay outcomes, and post-fix regression history across attempts. |
| **Phase 3 (Planned)** | **SAST & Code Auditing** | Combines deterministic static analyzer outputs with incremental cross-file reasoning and PR diff tracking. |
| **Phase 4 (Planned)** | **Grey-Box Fusion** | Unifies static source facts, live DAST surface assets, and executable PoCs inside one shared evidence graph. |
| **Phase 5 (Planned)** | **AppSec Ecosystem & Extensibility** | Exposes the FGS kernel, MCP tools, and skill packs as a reusable SDK integrated into CI/CD and security trackers. |

## 10. End-to-End DAST Workflow

In a typical authorized DAST engagement, human operators intervene at three points:

1. **Project setup**: Define target scope, upload optional static materials, and configure test identities.
2. **Interactive checkpoints**: Complete manual browser login/CAPTCHA handoffs and approve gated high-impact actions.
3. **Final review**: Inspect evidence-backed findings, coverage summaries, and generated reports before submission.

Between these checkpoints, agents autonomously map endpoints, audit frontend bundles, test vulnerabilities, verify high-impact claims, and merge findings that share a root cause. Before a finding is accepted, platform code verifies evidence quotes and control proofs against recorded artifacts, checks for duplicates, and delegates final formatting to a dedicated report run.
