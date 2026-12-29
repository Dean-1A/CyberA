export interface DenominatorScope {
  in_scope_assets: number;
  total_assets: number;
  tested_assets: number;
  risk_entries: number;
  scope_label: string;
}

export type CompletionGoalOutcome =
  | "goal_met"
  | "converged"
  | "converged_no_findings"
  | "completed_with_unverified_gaps"
  | "timed_out"
  | "in_progress"
  | "failed";

export type CompletionOutcomeCategory =
  | "empty_ledger"
  | "zero_reported"
  | "reported_zero_verified"
  | "achieved_with_gaps"
  | "verified_complete"
  | "in_progress";

export interface CompletionSummary {
  run_status: string;
  goal_outcome: CompletionGoalOutcome;
  outcome_category: CompletionOutcomeCategory;
  reported_count: number;
  machine_reproduced_count: number;
  human_confirmed_count: number;
  coverage_gaps: number;
  denominator_scope: DenominatorScope;
  ledger_empty: boolean;
}

export type SavedReport = {
  markdown: string;
  saved_at: string;
  model_id: string;
  chars: number;
  revision: string;
  parent_revision?: string | null;
  report_profile?: { id: string; name: string; version: string };
  completion_summary?: CompletionSummary;
  completion_summary_source?: "report_snapshot" | "current_project";
};

export type ReportPhase = "idle" | "collecting" | "materials_ready" | "connecting" | "waiting" | "writing" | "done" | "stopped" | "error";

export type ReportVersionChoice = {
  generationId?: string;
  phase: ReportPhase;
  source: "draft" | "saved";
};

/** The server publishes a successful generation under its own ID. Only use
 * snapshot metadata (and its bundle) with that snapshot's actual Markdown. */
export function reportDocument(
  run: { generationId?: string; phase: ReportPhase; text: string },
  saved: SavedReport | null | undefined,
  choice?: ReportVersionChoice,
) {
  const complete = run.phase === "done";
  const interrupted = run.phase === "error" || run.phase === "stopped";
  const sameRevision = !!saved && saved.revision === run.generationId;
  // The saved query can also finish before the latest-run poll on reopening.
  const newerSnapshot = complete && !!run.generationId && saved?.parent_revision === run.generationId;
  const selected = choice && choice.generationId === run.generationId && choice.phase === run.phase
    ? choice.source : undefined;
  const preferSaved = selected ? selected === "saved" : interrupted;
  const snapshot = sameRevision || newerSnapshot || (!complete && (!run.text || preferSaved)) ? saved : null;
  // Undefined means the initial saved-report query is in flight. Avoid briefly
  // displaying a discarded draft while waiting for the last complete version.
  const markdown = snapshot?.markdown ?? (interrupted && saved === undefined ? "" : run.text);
  return {
    snapshot,
    markdown,
    draft: !!markdown && !snapshot && !complete,
    canSwitch: !!saved && !!run.text && !sameRevision && !complete,
    awaitingSnapshot: complete && !snapshot,
  };
}
