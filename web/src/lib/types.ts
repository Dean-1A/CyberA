import type { CompletionSummary } from "../../report-viewer/src/document";
export type {
  CompletionGoalOutcome, CompletionOutcomeCategory, CompletionSummary, DenominatorScope,
} from "../../report-viewer/src/document";

/** DAST active egress pacing; "off" keeps full speed with passive backoff. */
export type EgressPacing = "off" | "quiet" | "balanced";

/** Per-project User-Agent handling at the recording gateway. */
export type UaMode = "default" | "append" | "replace";

/** Per-project custom User-Agent and request headers for recorded DAST egress. */
export interface EgressHeaders {
  ua_mode: UaMode;
  user_agent: string | null;
  headers: Record<string, string>;
  hosts: string[];
}

/** Project settings (GET/PUT /projects/{id}/settings): only those the
 * project's capabilities offer. Every investigation scene has the two
 * switches; egress pacing and custom headers need the recording gateway (DAST). */
export interface ProjectSettings {
  operator_attended?: boolean;
  decide_quiet_mode?: boolean;
  egress_pacing?: EgressPacing;
  egress_headers?: EgressHeaders;
}

export interface EvidenceCardTrafficSnapshot {
  position: number;
  traffic_id: string;
  role: string;
  note: string;
  method: string;
  url: string;
  status: number;
  content_type?: string;
  captured_at?: number | null;
  request_head: string;
  response_head: string;
  request_preview?: string | null;
  response_preview?: string | null;
  request_truncated: boolean;
  response_truncated: boolean;
  truncated: boolean;
  missing_reason?: string | null;
}

export interface EvidenceCardLinkedFact {
  fact_id: string;
  claim?: string | null;
  evidence?: string | null;
  withdrawn: boolean;
  withdrawn_reason?: string | null;
  truncated: boolean;
  missing_reason?: string | null;
}

export interface EvidenceCardSourceTarget {
  view: "findings" | "investigation";
  path: string;
  finding_id?: number;
  node_id?: string;
}

export type EvidenceCard =
  | {
      kind: "finding";
      id: string;
      finding_id: number;
      project_id: string;
      title: string;
      severity: string;
      threat_class: string;
      cwe_ids: string[];
      poe_level: number;
      verification_status: string;
      machine_reproduced: boolean;
      human_review_status?: string | null;
      verification_note?: string | null;
      risk_summary?: string | null;
      location?: string | null;
      mechanism?: string | null;
      asset_ids: string[];
      facts: EvidenceCardLinkedFact[];
      traffic_snapshots: EvidenceCardTrafficSnapshot[];
      truncated: boolean;
      missing_reason?: string | null;
      missing_reasons: string[];
      source_target: EvidenceCardSourceTarget;
    }
  | {
      kind: "fact";
      id: string;
      fact_id: string;
      project_id: string;
      claim: string;
      evidence?: string | null;
      withdrawn: boolean;
      withdrawn_at?: string | null;
      withdrawn_reason?: string | null;
      asset_ids: string[];
      linked_finding_ids: number[];
      artifacts: unknown[];
      created_at?: string | null;
      truncated: boolean;
      missing_reason?: string | null;
      missing_reasons: string[];
      source_target: EvidenceCardSourceTarget;
    };

export interface Project {
  finding_count?: number;
  completion_summary?: CompletionSummary;
  id: string;
  project_type: "dast";
  title: string;
  status: string;
  capabilities: string[];
  read_only?: boolean;
  owner_url?: string;
  namespace?: string;
  created_at: string;
  queued_at?: string | null;
  started_at?: string | null;
  execution_seconds?: number;
  preferred_worker?: string;
}
export interface Goal {
  id: string;
  description: string;
  status: string;
  seed_facts: string[];
  achieved_via_intent_id?: string;
  created_at?: string;
}
export interface Fact {
  basis?: "observed" | "inferred" | "unknown";
  context_ref?: unknown;
  withdrawn_at?: string | null;
  withdrawal_reason?: string | null;
  withdrawn_reason?: string | null;
  id: string;
  claim: string;
  asset_ids?: string[];
  observation_ids?: string[];
  evidence?: string;
  created_at?: string;
}
/** Risk-coverage ledger totals; `pk_max` dates them against later records. */
export interface RiskCoverageCounts {
  entries: number;
  assets: number;
  gaps: number;
  by_outcome: Record<string, number>;
  by_area: Record<string, Record<string, number>>;
  pk_max: number;
  /** Set on a completion snapshot: whether the run ended as a complete scan. */
  completeness?: { complete: boolean; state: string; label: string };
}
export interface SubGoal {
  id: string;
  goal_id: string;
  description: string;
  success_criteria?: string | null;
  summary?: string | null;
  status: "open" | "achieved" | "abandoned";
  evidence_facts: string[];
  created_by_run_id?: string | null;
  reason?: string | null;
  // Narrowed scope: replaced description/success_criteria with the reason.
  revisions?: SubgoalRevision[] | null;
  created_at: string;
  updated_at: string;
}
export interface SubgoalRevision {
  at: string;
  run_id?: string | null;
  reason?: string | null;
  previous: { description?: string; success_criteria?: string | null };
}
export interface Intent {
  id: string;
  created_by_run_id?: string | null;
  // One-line direction; older Steps have none.
  title?: string | null;
  description: string;
  from_facts: string[];
  to: string | null;
  produced?: string[];
  target_asset_ids?: string[];
  worker?: string;
  creator?: string;
  created_at: string;
  concluded_at?: string;
  goal_id?: string | null;
  sub_goal_id?: string | null;
  priority?: number;
  depends_on?: string[] | null;
  claimed_run_id?: string | null;
  last_heartbeat_at?: string;
  execution?: {
    segment?: number;
    awaiting_replan?: boolean;
    checkpoint?: string;
    outcome?: string;
    resume_from?: string;
    abandoned?: boolean;
    abandon_reason?: string;
    coverage?: { count: number; observation_ids: string[] };
    completion?: {
      outcome: string;
      /** Counts as of completion; the entries themselves stay in the ledger. */
      risk_coverage?: RiskCoverageCounts;
    };
  };
}
export interface RunResult {
  tool_name: string;
  arguments: {
    intents?: Pick<Intent, "description" | "from_facts">[];
    from_facts?: string[];
    [key: string]: unknown;
  };
}
export interface Usage {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens?: number;
  cache_hit_rate?: number;
}
export interface AgentBudget {
  max_seconds: number | null;
  max_turns: number | null;
}
export interface BudgetUsage {
  limits: AgentBudget;
  turns_completed: number;
  elapsed_seconds: number;
  yield_reason?:
    "time_budget" | "max_turns" | "planner_stop" | "planner_checkpoint" | null;
  settlement: boolean;
}
export interface Attempt {
  attempt: number;
  status: string;
  session_id?: string;
  started_at?: string;
  finished_at?: string;
  worker_replica?: string;
  environment_id?: string;
  lease_expires_at?: string;
  error_code?: string;
  error_detail?: string;
  budget?: BudgetUsage | null;
}
export interface Run {
  model_switch?: {
    from_run_id: string;
    from_model: string;
    to_model: string;
    reason: string;
    resume: boolean;
  } | null;
  error_detail?: string | null;
  run_id: string;
  task_kind: string;
  work_ref?: string;
  status: string;
  model?: string;
  llm_model_id?: string;
  environment_id?: string;
  worker?: string;
  event_count: number;
  parent_run_ids?: string[];
  attempts?: Attempt[];
  usage?: Usage;
  budget?: BudgetUsage | null;
  agent_budget?: AgentBudget | null;
  settlement?: boolean;
  reason_cause?: "frontier" | "heartbeat" | "idle";
  trigger_sources?: { kind: string; id: string }[];
  result?: RunResult;
  created_at?: string;
  finished_at?: string;
  resumed_from_session?: boolean;
}
export interface Approval {
  id: string;
  run_id: string;
  attempt: number;
  tool: string;
  command: string;
  rationale: string;
  audit_reason: string;
  status:
    "pending" | "approved" | "denied" | "consumed" | "expired" | "cancelled";
  created_at: string;
  expires_at: string;
  decided_at?: string | null;
  consumed_at?: string | null;
  note: string;
}
export interface RunEvent {
  id?: number;
  run_id?: string;
  turn_index?: number | null;
  attempt?: number;
  seq: number;
  kind: string;
  content: string;
  tool_name?: string;
  call_id?: string;
  agent_id?: string;
  parent_id?: string;
  usage?: Usage | null;
  recorded_at: string;
  is_error?: boolean;
  result?: RunEvent;
}
export interface ColdCard {
  branch_key: string;
  subgoal_id?: string | null;
  member_step_ids: string[];
  member_fact_ids: string[];
  title?: string;
  summary: string;
  conditions: string[];
  gaps: string[];
  source_refs: { kind: string; id: string }[];
  observations?: {
    fact_id: string;
    claim?: string;
    basis?: string;
    withdrawn?: boolean;
  }[];
  status: "valid" | "stale" | "unknown";
  invalid_reasons: string[];
  version_id?: string;
}
export interface HeatProjection {
  schema_version?: number | string;
  view_version: string;
  hot_steps: string[];
  hot_facts: string[];
  heat_reasons: Record<string, string[]>;
  cold_cards: ColdCard[];
}
export interface Detail {
  fgs_projection?: HeatProjection;
  project: Project;
  completion_summary?: CompletionSummary;
  budget_stop?: {
    reason: "token_limit" | "usage_unavailable";
    total_tokens: number;
    token_budget_limit: number;
  } | null;
  // DAST projects only.
  settings?: ProjectSettings;
  deadline_summary?: {
    execution_seconds: number;
    budget_seconds: number;
    findings: { id: number; validation_level: string | null }[];
    unfinished_steps: {
      id: string;
      description: string;
      checkpoint: string | null;
      from_facts: string[];
      produced: string[];
    }[];
    risk_coverage?: RiskCoverageCounts;
  };
  asset_revision?: number;
  origin?: { description: string };
  workspace_url?: string | null;
  active_goal_id?: string;
  phase?: string;
  goals?: Goal[];
  subgoals?: SubGoal[];
  facts?: Fact[];
  intents?: Intent[];
  hints?: { id: string; content: string; creator: string }[];
}
export interface GraphNode {
  id: string;
  parent?: string;
  evidenceFactIds?: string[];
  // A folded SubGoal: its Steps and Facts are hidden in the work view.
  collapsed?: boolean;
  label: string;
  kind: string;
  description?: string;
  // A Step's one-line direction, shown on its card in place of the description.
  title?: string;
  // A last card line, e.g. a Step's basis and product counts.
  footnote?: string;
  // A concluded Step the Agent now reads as a cold summary card.
  cold?: boolean;
  // Main line only: whether a Step with products shows its Fact nodes
  // (double-click toggles). Undefined where that toggle does not apply.
  factsOpen?: boolean;
  status?: string;
  state?: string;
  intentId?: string;
}
export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  kind?: string;
  intentId?: string;
  runId?: string;
  subgoalId?: string;
  status?: string;
  description?: string;
}
export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
}
export type Selection = { type: "node" | "edge"; id: string };
