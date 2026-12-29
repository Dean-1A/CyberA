# Runtime Harness: Server, Dispatcher, and Worker Execution

The CyberA runtime harness is scenario-agnostic infrastructure that wraps language models in deterministic machinery covering orchestration, context assembly, tool mediation, resource quotas, acceptance gates, recovery, and observability. It powers **Phase 1 Complete DAST** today and supports Phases 2–5 (PoC verification, SAST, and Grey-Box Fusion) without changing Dispatcher's execution contract.

Three components divide ownership cleanly:

- **Server (`server/`)** decides what should happen next based on project state and validates whether submitted work satisfies scenario acceptance rules.
- **Dispatcher (`dispatcher/`)** decides when resources are available to execute a run, manages Docker containers and LLM key leases, and guarantees durable result delivery.
- **Pi Worker (`container/`)** executes model turns and tools inside the assigned sandbox under budget and approval constraints.

## 1. System Topology and State Ownership

```mermaid
flowchart TB
    CLI["Unified CLI (cyber-agent)<br/>13 Command Groups · Ops Control Plane"]
    UI["Web Workbench (React)<br/>Graph · Findings · Assets · HITL · Reports"]

    subgraph S["CyberA Server · Business Orchestration"]
      API["FastAPI / ProjectService"]
      C["RunCoordinator<br/>Admission · Sync · Recovery"]
      F["InvestigationScenario<br/>FGS Scheduler + DastBinding"]
      R["Live Tools / ResultService<br/>Validation · Graph Writes · Acceptance"]
      B[("Business DB<br/>Projects · Graph · ProjectRuns")]
      API --> C
      C --> F
      F <--> B
      R --> B
      API <--> B
    end

    subgraph D["Agent Dispatcher · Execution Control Plane"]
      RS["RunService + Daemon<br/>Queues · Attempts · Key Leases"]
      EX["RunExecutor<br/>Environments · Sessions · Budgets · Events"]
      OUT["LiveToolGateway / CallbackDelivery"]
      E[("Execution DB<br/>Runs · Attempts · Events · Outbox")]
      RS --> EX
      RS <--> E
      E --> OUT
    end

    subgraph W["Project-Scoped Docker Environment"]
      P["Pi Worker + Extensions<br/>Turns · Tools · Sessions"]
      T["Result Tool / Local Submission"]
      P --> T
    end

    CLI <-->|"Project, Traffic & Telemetry APIs"| API
    UI <-->|"Project APIs & Approvals"| API
    C -->|"RunSpec & Control"| RS
    API -->|"Trajectories & Approvals"| RS
    EX -->|"Launch & Monitor"| P
    P -->|"Events"| EX
    T -->|"Read Submission"| EX
    EX -->|"Persist Events & Results"| RS
    P -->|"Live Tools"| OUT
    OUT -->|"Live Calls · Preflight · Callbacks"| R
    P <-->|"Inference"| M["Upstream LLM"]
    P -->|"Explicit Proxy"| G["Egress Gateway"]
    G --> A[("Traffic Archive")]
    A -.->|"Evidence Lookup"| R
```

Both services commit local transactions and reconcile by shared `run_id`. They may share a MySQL instance using separate schemas or namespaces, while keeping strict write ownership (the Server rows below list the core FGS tables alongside scenario asset, primitive, hypothesis, and report tables):

| Question | Primary Owner | Key Tables |
| --- | --- | --- |
| What remains unfinished in a project? | Server | Core FGS tables: `investigation_goals`, `investigation_subgoals`, `investigation_intents`, `investigation_facts` |
| What was frozen as input for a run? | Server | `project_runs.spec_json`, `project_runs.context_json` |
| How many attempts ran and in which container? | Dispatcher | `agent_runs`, `agent_run_attempts`, `execution_environments`, `llm_key_leases` |
| What did the model say and which tools ran? | Dispatcher | `agent_run_events` |
| Which claims were accepted by business logic? | Server | Graph output edges, tool receipts, committed `project_runs` (delivery tracked in `callback_outbox`) |

Three boundaries separate runtime identity:
1. Both FastAPI services run independent background loops (`RunCoordinator` and `DispatcherDaemon`).
2. Multiple runs in a project can reuse one Docker **environment** (workspace).
3. Model **sessions** carry separate identities; two runs in the same environment have independent conversation histories unless a run explicitly resumes a validated prior session.

Key entrypoints:
- [Server app assembly](../server/cyber_agent/app.py)
- [Server CLI entrypoint](../server/cyber_agent/cli.py) · [CLI parser](../server/cyber_agent/cli_app/parser.py) · [CLI ops routes](../server/cyber_agent/api/routes/cli_ops.py)
- [Dispatcher CLI assembly](../dispatcher/src/agent_dispatcher/cli.py)
- [Local Compose topology](../deploy/local/compose.yaml)
- [Server MySQL schema](../server/sql/mysql_schema.sql) · [Dispatcher MySQL schema](../dispatcher/sql/mysql_schema.sql)

## 2. Object Granularity

| Object | Scope | Role |
| --- | --- | --- |
| **Project / Goal** | Investigation unit | Holds budgets, allowed capabilities, and acceptance criteria. |
| **Step (Intent)** | Schedulable unit of work | Persists across runs with priority, dependencies, claim state, and checkpoints. |
| **Run** | Immutable execution contract | One `decide`, `execute`, `execute_conclude`, or `report` delegation frozen in `AgentRunSpecV1`. |
| **Attempt** | Execution try within a Run | Increments when Dispatcher retries a transient execution fault. |
| **Turn** | Single model inference step | An Attempt executes multiple turns and tool calls until completion or budget limit. |
| **Session / Environment** | Conversation vs. sandbox | Sessions can resume across runs; project workspaces persist across sessions. |

Business records also separate three evidence levels:
- **Hint**: Operator or system guidance.
- **Fact**: A cited assertion backed by evidence, which can be referenced or retracted.
- **Finding**: A vulnerability claim with its own verification status and linked evidence.

Key entrypoints:
- [Graph repository](../server/cyber_agent/scenarios/investigation/repository.py)
- [Dependency and claim rules](../server/cyber_agent/scenarios/investigation/fgs/graph.py)
- [Shared run contracts](../packages/dispatcher-contracts/src/dispatcher_contracts/models.py)

## 3. Outer Orchestration Loop

```mermaid
flowchart TD
    W["Project Created · waiting"] -->|"Capacity available"| I["initializing · Seed materials"]
    I --> S["active · Coordinator tick"]
    S --> Q{"Eligible FGS work?"}
    Q -->|"Initial, frontier advanced, or idle check"| D["decide · Plan & review"]
    Q -->|"Eligible Step"| X["execute · Work on Step"]
    Q -->|"Pending handoff"| K["execute_conclude · Bounded handoff"]
    D -->|"Add or adjust Steps"| S
    X -->|"Facts, completion, checkpoint, or yield"| S
    K -->|"Save handoff"| S
    S -->|"Operator pause or token budget cap"| P["paused"]
    P -->|"Resumed"| S
    S -->|"Dynamic or operator verification"| VF["verifying"]
    VF -->|"Verification finished"| S
    D -->|"propose_completion"| V{"Scenario acceptance passes?"}
    V -->|"Gaps remain"| D
    V -->|"Accepted"| Z["completed"]
    S -->|"Timeout or unrecoverable fault"| H["timed_out / failed"]
    Z -.->|"On demand"| R["Independent report Run"]
    H -.->|"When eligible"| R
```

1. **Admission and reconciliation**: `RunCoordinator.tick()` refreshes capacity snapshots, recovers interrupted result commits, syncs active runs, admits waiting projects, dispatches FGS work, and cleans up terminated environments.
2. **Pause and verification states**: A project enters `paused` when an operator pauses it or a token budget limit is reached, and resumes cleanly without losing graph state. Projects enter `verifying` while awaiting operator input or isolated dynamic verification passes without holding a full project admission slot.
3. **Overlapping planning, browser concurrency, and anti-local-optimum scheduling**: When a project's concurrency limit is at least 2, one slot is reserved for `decide` while remaining slots run `execute` or `execute_conclude`. When the limit is 1, `decide` waits for active execution to finish. Steps using `browser_mode="shared_project"` serialize on the project browser lock, while Steps using `browser_mode="isolated_context"` (when isolated browser contexts are enabled; degrades safely to `shared_project` otherwise) run concurrently with `shared_project` steps. Claimable Steps are ordered by `rank_claimable_steps`, balancing base priority (`1–10`) with wait-time aging (`+1`/10 min, cap `+3`), low-yield branch burn penalties (`-3`), and per-SubGoal concurrency diversity (`-2` per active sibling).
4. **Revision-safe wakeup & Decide Quiet Mode**: A `decide` run snapshots `frontier_revision` on launch and commits that input revision as its checkpoint upon completion. Any fact written concurrently advances `frontier_revision`, triggering a follow-up planning pass subject to `debounce_seconds` and `min_reason_interval_seconds`. When `quiet_decide` is enabled and Execute work is running, routine wakeups defer up to `QUIET_HEARTBEAT_SECONDS` (600 s), while `hint`, `finding`, `model_recovery`, and `chain_opportunity` triggers always wake Decide immediately.
5. **Two-step completion, session reset & enforced verification**: `propose_completion` checks evidence, settled subgoals, in-scope asset coverage, saturation diversity, and—when `skeptic_verifier_mode` is `enforce`—confirms no high/critical findings remain pending or rejected by the zero-history `skeptic_verifier` before storing the proposal in run context. Final `finish_decide` callback acceptance re-verifies those checks before marking the goal and project `completed`. To recover stuck branches without losing workspace files or committed facts, the Planner can invoke `resume_steps(fresh_session=True)` to restart an `awaiting_replan` Step in a fresh model session.

Key entrypoints:
- [Project creation](../server/cyber_agent/core/projects/service.py)
- [RunCoordinator loop](../server/cyber_agent/core/runs/coordinator.py)
- [FGS scheduler](../server/cyber_agent/scenarios/investigation/fgs/scheduler.py) · [Slot policy](../server/cyber_agent/scenarios/investigation/fgs/policy.py)
- [DAST acceptance adapter](../server/cyber_agent/scenarios/investigation/dast/adapter.py)

## 4. Inner Loop: Context, Budgets, and Quotas

Server compiles each run into an immutable `AgentRunSpecV1` containing model selection, worker and runtime profiles, role-scoped working view, allowed tools, budget limits, approval policy, and optional session resume reference.

| Run Type | Model Stage | Responsibility | Terminal Tool |
| --- | --- | --- | --- |
| `decide` | `reason` | Review global state, manage subgoals and steps, propose completion | `finish_decide` |
| `execute` | `explore` | Investigate one step, emit facts and observations | `finish_intent` or `save_checkpoint` |
| `execute_conclude` | Inherited session (`conclude` budget) | Summarize progress under restricted tools after a yield | `conclude_intent`, `finish_intent`, or `save_checkpoint` |
| `report` | `reason` (report profile) | Compile deliverable report from persisted project state | `submit_report` |

Default per-stage turn and time budgets and scheduling cadences are defined by `AgentRuntimeSettings` in [`agent_runtime.py`](../server/cyber_agent/core/agent_runtime.py):
- `enabled`: defaults to `False` as an explicit rollout toggle (old projects and in-flight frozen Runs are never rewritten). Enabling `agent_runtime.enabled` via `/settings/models` or API requires Dispatcher capabilities to advertise worker profiles supporting both `agent_budget_worker_profiles` and `live_tools_worker_profiles`.
- Stage budgets (per scenario): `reason` (`decide`) 180 s / 20 turns, `explore` (`execute`) 1200 s / 100 turns, `conclude` (`execute_conclude`) 90 s / 5 turns.
- Scheduling & project timeout knobs: `debounce_seconds` (default `2`, range `0–60`), `min_reason_interval_seconds` (default `15`, range `1–300`), and per-scenario `project_timeout_seconds` (default `None`, inheriting deployment defaults or `CYBER_AGENT_DAST_TIMEOUT_SECONDS`).

When enabled, the effective stage budget is frozen into `execution.agent_budget` for each run, while project policies cap total token usage and overall project wall-clock time. Runs with role `skeptic_verifier` intentionally strip prior conversation history and project harnesses, injecting only the isolated finding claim, PoC, baseline traffic references, and authorization scope; Steps resumed with `fresh_session=True` similarly omit any prior session resume reference.

Capacity is checked at two layers:
1. **Server** evaluates global, scenario, and project concurrency limits against Dispatcher's capacity snapshot before submitting a run.
2. **Dispatcher** acquires row locks in a database transaction during admission, checks session availability, and reserves an upstream LLM key lease before launching an Attempt. If process termination cannot be confirmed when a run ends, the lease enters `uncertain` until background recovery confirms release.

Key entrypoints:
- [Prompt assembly](../server/cyber_agent/scenarios/investigation/scenario_prompts.py) · [Heat projection](../server/cyber_agent/scenarios/investigation/fgs/heat.py)
- [RunSpec drafting](../server/cyber_agent/scenarios/investigation/scenario_drafting.py) · [Capacity](../server/cyber_agent/core/runs/capacity.py)
- [Dispatcher daemon](../dispatcher/src/agent_dispatcher/runs/daemon.py) · [Admission](../dispatcher/src/agent_dispatcher/runs/admission.py) · [Key leases](../dispatcher/src/agent_dispatcher/llm/leases.py)
- [RunExecutor](../dispatcher/src/agent_dispatcher/runs/executor.py) · [Pi driver](../dispatcher/src/agent_dispatcher/agents/pi/driver.py)

## 5. Execution Round Trip and Return Channels

```mermaid
sequenceDiagram
    participant U as Workbench
    participant S as Server
    participant D as Dispatcher
    participant P as Pi Worker

    S->>S: Claim Step, freeze RunSpec, commit
    S->>D: Query or create Run by run_id
    D->>D: Queue -> Claim Attempt & Key Lease
    D->>P: Prepare environment, session, skills, tools
    P-->>D: Stream stdout/tool events
    D->>D: Persist agent_run_events
    P->>D: Live Tool (record_fact)
    D->>S: LiveToolInvocation
    S->>S: Write Fact, edges, advance frontier
    S-->>D: Fact ID receipt
    D-->>P: Return F1
    P->>D: Request ResultPreflight (read-only)
    D->>S: Validate terminal submission
    S-->>D: Preflight decision
    D-->>P: Preflight response
    P->>P: Result Tool writes local submission
    D->>P: Collect ResultSubmission
    D->>D: Persist result + CallbackOutbox
    D->>S: ResultCallback
    S->>S: Re-validate, commit result_committing -> succeeded
    S-->>D: CallbackAck accepted
    D->>D: Mark delivered, Run succeeded
    U->>S: Fetch project view & incremental events
```

Three distinct return paths answer three separate questions:

| Channel | Purpose | Consistency Semantics |
| --- | --- | --- |
| **Events** | Real-time observability | Append-only stream in `agent_run_events`; never mutates business graph state. |
| **Live Tools** | Immediate shared state writes | Validated by Dispatcher (attempt token) and Server (goal, claim ownership, schema); idempotent by `(run_id, attempt, call_id)`. |
| **Result Tool** | Formal run handoff | Persisted locally by the sandbox Result Tool, collected by Dispatcher, stored with a durable outbox, and re-validated on callback by Server. |

Key entrypoints:
- [Server live tools](../server/cyber_agent/scenarios/investigation/live_tools.py) · [Dispatcher live tool gateway](../dispatcher/src/agent_dispatcher/runs/live_tools.py)
- [Sandbox Result Tool](../dispatcher/src/agent_dispatcher/sandbox_tools/result/server.py)
- [Dispatcher outbox & delivery](../dispatcher/src/agent_dispatcher/callbacks/delivery.py) · [Server callbacks](../server/cyber_agent/core/runs/callbacks.py)
- [Frontend trajectory view](../web/src/runs/Trajectory.tsx)

## 6. Retries, Yield Handoffs, and Crash Recovery

| Failure Mode | Recovery Mechanism | Preserved Identity |
| --- | --- | --- |
| Lost create-run HTTP response | Server queries by `run_id` and retries creation with the identical frozen spec. | Same `run_id` and spec hash. |
| Transient worker/runtime fault | Dispatcher transitions the run to `retry_wait` and schedules a new Attempt. | Same `run_id`, incremented Attempt. |
| Budget exhausted without terminal submission | Run ends as `yielded`; scheduler launches a bounded `execute_conclude` run resuming the session. | Same Step, new conclusion Run. |
| Lost callback acknowledgement | Dispatcher retries outbox delivery (with backoff, up to 100 attempts); Server recognizes already-committed submissions and re-acks. | Same submission ID and digest; no extra model turns. |

When Server receives a callback, it first records `result_committing`, applies business graph mutations together with local `succeeded` status in one transaction, and then returns `CallbackAck`. Interrupted commits recover automatically on startup or subsequent coordinator ticks.

## 7. Diagnostics Quick Reference

CLI diagnostic commands (run from `server/` via `uv run cyber-agent ...`):

- `cyber-agent doctor [--deep]` — Verify Server/Dispatcher connectivity, runtime profiles, admin status, model directory, and binding faults.
- `cyber-agent watch <pid> --follow` — Tail project status, pending HITL queues, and live run trajectories.
- `cyber-agent graph telemetry <pid>` — Inspect token/wall-clock budget state, per-run DB outputs, branch efficiency, and gateway `high_block_prefixes`.
- `cyber-agent traffic search <pid> [--host ...] [--path ...]` — Search archived project HTTP exchanges without shelling into the gateway.

| Symptom | First Checks |
| --- | --- |
| Project stays `waiting` | Project concurrency slot limit, stage model pool configuration, Dispatcher capacity snapshot (`cyber-agent doctor --deep`). |
| Project is `active` but a Step has no Run | Unmet `depends_on` predecessors, existing claim, `awaiting_replan` status, or unreleased `shared_project` browser lock (`cyber-agent watch <pid>`). |
| Run stays `queued` | Dispatcher admission wait reason, active LLM key leases (`cyber-agent model leases`), or conflicting session lock. |
| Trajectory looks complete but Step stays open | Inspect `result.tool_name`, `yielded` status, `awaiting_replan`, or pending callback delivery in `callback_outbox`. |
| All Steps finished but project stays active | Compare `frontier_revision` against `reason_checkpoint_revision`, check `cyber-agent graph telemetry <pid>`, and inspect completion acceptance rejections (including `enforce` skeptic verification or single-SubGoal diversity gaps). |

## 8. Recommended Reading Path

To trace one complete execution cycle in code, read in order:
1. [RunCoordinator](../server/cyber_agent/core/runs/coordinator.py)
2. [FGS Scheduler](../server/cyber_agent/scenarios/investigation/fgs/scheduler.py)
3. [RunSpec Drafting](../server/cyber_agent/scenarios/investigation/scenario_drafting.py)
4. [RunExecutor](../dispatcher/src/agent_dispatcher/runs/executor.py)
5. [Result Callbacks](../server/cyber_agent/core/runs/callbacks.py)
6. [Investigation Scenario](../server/cyber_agent/scenarios/investigation/scenario.py)
