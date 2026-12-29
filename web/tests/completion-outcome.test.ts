import { describe, expect, it } from "vitest";
import {
  completionOutcome,
  completionSummaryCounts,
  completionSummaryLabel,
  completionSummaryMeta,
} from "../src/investigation/fgs-presentation";
import type { CompletionSummary, Detail, Intent } from "../src/lib/types";
import { data } from "./fixtures/fgs";

const completion = (id: string, outcome?: string): Intent => ({
  ...data.intents![0],
  id,
  to: "goal",
  execution: outcome ? { completion: { outcome } } : {},
});

const detail = (status: string, intents: Intent[]): Detail => ({
  ...data,
  project: { ...data.project, status },
  intents,
});

describe("completionOutcome", () => {
  it("names how a completed project concluded", () => {
    expect(
      completionOutcome(
        detail("completed", [completion("i9", "converged_no_findings")]),
      ),
    ).toBe("converged_no_findings");
  });

  it("is absent until the project is completed, even if an earlier Goal concluded", () => {
    expect(
      completionOutcome(
        detail("active", [completion("i9", "converged_no_findings")]),
      ),
    ).toBeUndefined();
  });

  it("uses the latest completion Intent after a Goal was reopened and finished again", () => {
    expect(
      completionOutcome(
        detail("completed", [
          completion("i1", "converged_no_findings"),
          completion("i2", "goal_met"),
        ]),
      ),
    ).toBe("goal_met");
  });

  it("takes the outcome as recorded when the completion stores risk-coverage counts", () => {
    const current = completion("i9", "completed_with_unverified_gaps");
    current.execution!.completion!.risk_coverage = {
      entries: 2,
      assets: 2,
      gaps: 1,
      by_outcome: { no_issue_found: 2 },
      by_area: { injection: { no_issue_found: 2 } },
      pk_max: 2,
      completeness: {
        complete: true,
        state: "complete",
        label: "目标自然达成",
      },
    };
    expect(completionOutcome(detail("completed", [current]))).toBe(
      "completed_with_unverified_gaps",
    );
  });

  it("ignores Steps that are not completion Intents and completions without an outcome", () => {
    expect(
      completionOutcome(
        detail("completed", [
          { ...data.intents![0], execution: { completion: { outcome: "x" } } },
          completion("i2"),
        ]),
      ),
    ).toBeUndefined();
  });
});

function makeSummary(
  partial: Partial<CompletionSummary> = {},
): CompletionSummary {
  return {
    run_status: "completed",
    goal_outcome: "converged",
    outcome_category: "verified_complete",
    reported_count: 1,
    machine_reproduced_count: 1,
    human_confirmed_count: 0,
    coverage_gaps: 0,
    denominator_scope: {
      in_scope_assets: 3,
      total_assets: 4,
      tested_assets: 3,
      risk_entries: 3,
      scope_label: "范围内资产 3/3（总资产 4 · 风险项 3）",
    },
    ledger_empty: false,
    ...partial,
  };
}

describe("completionSummaryLabel and counts", () => {
  it("maps the canonical completion categories consistently", () => {
    expect(
      completionSummaryLabel(
        makeSummary({
          outcome_category: "empty_ledger",
          ledger_empty: true,
          reported_count: 0,
          machine_reproduced_count: 0,
        }),
      ),
    ).toBe("空台账");
    expect(
      completionSummaryLabel(
        makeSummary({
          outcome_category: "zero_reported",
          goal_outcome: "converged_no_findings",
          reported_count: 0,
          machine_reproduced_count: 0,
        }),
      ),
    ).toBe("零上报收敛");
    expect(
      completionSummaryLabel(
        makeSummary({
          outcome_category: "reported_zero_verified",
          reported_count: 2,
          machine_reproduced_count: 0,
        }),
      ),
    ).toBe("有上报零验证");
    expect(
      completionSummaryLabel(
        makeSummary({
          outcome_category: "achieved_with_gaps",
          goal_outcome: "completed_with_unverified_gaps",
          coverage_gaps: 2,
        }),
      ),
    ).toBe("带未验证缺口完成");
    expect(
      completionSummaryLabel(
        makeSummary({
          outcome_category: "verified_complete",
          goal_outcome: "goal_met",
        }),
      ),
    ).toBe("已验证完成");
    expect(
      completionSummaryMeta(
        makeSummary({
          run_status: "active",
          goal_outcome: "in_progress",
          outcome_category: "in_progress",
        }),
      ).label,
    ).toBe("进行中");
  });

  it("formats compact server-sourced counts including human confirmed, gaps, and empty ledger", () => {
    expect(
      completionSummaryCounts(
        makeSummary({
          reported_count: 3,
          machine_reproduced_count: 2,
          human_confirmed_count: 1,
          coverage_gaps: 4,
        }),
      ),
    ).toBe("上报 3 · 机器验证 2 · 人工确认 1 · 缺口 4");

    expect(
      completionSummaryCounts(
        makeSummary({
          outcome_category: "empty_ledger",
          ledger_empty: true,
          reported_count: 0,
          machine_reproduced_count: 0,
          coverage_gaps: 0,
        }),
      ),
    ).toBe("上报 0 · 机器验证 0 · 空台账");
  });
});
