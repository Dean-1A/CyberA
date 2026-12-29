import type { RiskCoverageCounts } from "../../lib/types";

export type AssetKind = "domain" | "ip" | "service" | "web_origin" | "endpoint";
export type AssetIdentity = {
  host?: string;
  port?: number;
  scheme?: string;
  transport?: string;
  method?: string;
  path?: string;
  route_kind?: string;
  origin?: { scheme: string; host: string; port: number };
};
export type MaterialRef = {
  path: string;
  symbol?: string;
  evidence_id?: string;
};
export type Observation = {
  id: string;
  intent_id: string;
  run_id: string;
  attempt: number;
  summary: string;
  created_at: string;
  attributes: {
    source_kind?: string;
    descriptor?: string;
    material_ref?: MaterialRef;
    root_domain?: string;
    parameters?: { name: string; location: string }[];
  };
};
export type Asset = {
  id: string;
  kind: AssetKind;
  label: string;
  identity: AssetIdentity;
  realm_id: string;
  role:
    | "observed"
    | "material"
    | "derived"
    | "imported"
    | "planned"
    | "discovered"
    | "context"
    | "touched";
  scope_status: "unknown" | "in_scope" | "out_of_scope";
  host_asset_id: string | null;
  root_asset_id: string | null;
  domain_level: "root" | "subdomain" | null;
  first_seen_at: string;
  last_seen_at: string;
  finding_count?: number;
  latest_observation?: {
    summary: string;
    attributes_json: Observation["attributes"];
  } | null;
};
export type AssetPage = {
  items: Asset[];
  total: number;
  next_cursor: number | null;
  asset_revision: number;
};
export type AssetSummary = {
  total: number;
  by_kind: Partial<Record<AssetKind, number>>;
  root_domains: number;
  subdomains: number;
  by_scope: Record<string, number>;
};
/** The newest risk-coverage entry of one (asset, risk_area) pair. */
export type RiskCoverageEntry = {
  observation_id: string;
  asset_id: string;
  risk_area: string;
  outcome:
    | "reported"
    | "no_issue_found"
    | "ruled_out"
    | "not_applicable"
    | "needs_followup";
  evidence: string | null;
  reason: string | null;
  gap: string | null;
  intent_id: string;
  created_at: string;
};
export type CoverageSummary = {
  total: number;
  tested: number;
  material_unprobed_total?: number;
  imported_total: number;
  unknown_total: number;
  out_of_scope_total: number;
  untested_by_kind: Record<string, number>;
  note: string;
  /** DAST only: risk-coverage ledger totals. */
  risk_coverage?: RiskCoverageCounts;
};
export type AssetRelation = {
  id: string;
  src_asset_id: string;
  dst_asset_id: string;
  kind: string;
  basis: string;
};
export type AssetDetail = Asset & {
  observations: Observation[];
  observations_truncated: boolean;
  relations: AssetRelation[];
  steps: { intent_id: string; role: string }[];
  facts: { fact_id: string }[];
  findings: { finding_id: number }[];
  steps_truncated: boolean;
  facts_truncated: boolean;
  findings_truncated: boolean;
};
export type AssetGraph = {
  nodes: Asset[];
  edges: AssetRelation[];
  total_nodes: number;
  truncated: boolean;
  depth: number;
  center: string | null;
};
export type PoeLevel = 0 | 1 | 2 | 3 | 4;
export type VerificationStatus =
  "verified" | "unverified" | "blocked" | "not_assessed" | "false_positive";
export type EvidenceQuote = {
  source: "traffic" | "fact";
  ref: string;
  quote: string;
  matched?: boolean;
};
export type ProductFinding = {
  id: number;
  title: string;
  severity: string;
  poe_level: PoeLevel;
  verification_status: VerificationStatus;
  threat_class: string;
  risk_summary?: string;
  created_at: string;
};
export type FindingTraffic = {
  position: number;
  traffic_id: string;
  role: "baseline" | "proof" | "verification" | "supporting";
  note: string;
  method: string;
  url: string;
  status: number;
  captured_at: number;
  request: string | null;
  response: string | null;
  request_truncated?: boolean;
  response_truncated?: boolean;
  error?: string;
};
export type FindingDetail = ProductFinding & {
  followup_steps?: {
    step_id: string;
    question: string;
    closed: boolean;
    conclusion: string | null;
    fact_ids: string[];
  }[];
  traffic_evidence?: FindingTraffic[];
  report: string;
  investigation_context: {
    report_schema_version: 2;
    cwe_ids: string[];
    location: string;
    target_revision: string;
    mechanism: string;
    preconditions: string;
    poe_level: PoeLevel;
    verification_status: VerificationStatus;
    verification_note: string | null;
    verification_downgrade?: string;
    evidence_quotes: EvidenceQuote[];
    reproduction_steps: string[];
    asset_ids: string[];
    fact_ids: string[];
    evidence: { id: string; claim: string; evidence: string }[];
    intent_id: string;
    run_id: string;
    attempt: number;
    validation_level: string;
  };
};
export type Occurrence = {
  id: number;
  run_id: string;
  attempt: number;
  intent_id: string;
  goal_id: string;
  created_at: string;
};

export type HumanReviewStatus =
  | "pending"
  | "confirmed"
  | "rejected"
  | "needs_more_evidence";

export interface FindingHumanReview {
  status: HumanReviewStatus;
  evidence_viewed_first: boolean;
  evidence_viewed_at: string | null;
  reviewer: string | null;
  note: string | null;
  decided_at: string | null;
}

export interface FindingReviewEntry {
  finding_id?: string;
  machine_reproduced: boolean;
  machine_reproduced_at?: string | null;
  skeptic_verdict?: string | null;
  human_review: FindingHumanReview;
  retest?: {
    status: "not_retested" | "resolved" | "still_present" | "inconclusive";
    retest_run_id?: string | null;
    updated_at?: string | null;
    note?: string | null;
  };
}

export interface ProjectOutcome {
  project_id: string;
  version: number;
  parent_version: number | null;
  run_status: string;
  goal_outcome: string;
  summary: Record<string, unknown>;
  finding_reviews: Record<string, FindingReviewEntry>;
  reason: string;
  created_by: string;
  created_at: string;
}
