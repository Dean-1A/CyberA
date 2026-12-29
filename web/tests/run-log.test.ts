import { describe, expect, it } from "vitest";
import { runOutputs, runFact, runProgress } from "../src/domain/logic";
import type { Intent, Run } from "../src/lib/types";

const run: Run = {
  run_id: "r1",
  task_kind: "execute_conclude",
  work_ref: "i001",
  status: "succeeded",
  event_count: 3,
  created_at: "2026-06-01T08:00:00Z",
  finished_at: "2026-06-01T08:02:00Z",
};
const intent: Intent = {
  id: "i001",
  description: "完整探索描述".repeat(30),
  from_facts: ["origin"],
  to: "f001",
  created_at: run.created_at!,
};
const fact = { id: "f001", claim: "已确认边界条件", evidence: "parser.c:42" };
const data = { intents: [intent], facts: [fact] };

describe("run log", () => {
  it("resolves the persisted Fact only for a successful conclusion", () => {
    expect(runFact(run, intent, [fact])).toEqual(fact);
    expect(
      runFact({ ...run, status: "failed" }, intent, [fact]),
    ).toBeUndefined();
    expect(
      runFact({ ...run, status: "running" }, intent, [fact]),
    ).toBeUndefined();
    expect(
      runFact({ ...run, task_kind: "execute" }, intent, [fact]),
    ).toBeUndefined();
    expect(runFact(run, intent, [])).toBeUndefined();
    expect(runOutputs(run, data)).toEqual([
      { kind: "fact", id: "f001", text: fact.claim, evidence: fact.evidence },
    ]);
  });
  it("omits placeholder descriptions when there is no output", () => {
    for (const task_kind of ["execute", "decide"]) {
      expect(runOutputs({ ...run, task_kind }, data)).toEqual([]);
    }
    expect(runOutputs({ ...run, status: "running" }, data)).toEqual([]);
    expect(runOutputs({ ...run, status: "cancelled" }, data)).toEqual([]);
  });
  it("keeps every complete intent and error without narrative prefixes", () => {
    const reason = {
      ...run,
      task_kind: "reason",
      result: {
        tool_name: "create_intents",
        arguments: {
          intents: [intent, { ...intent, description: "第二条探索" }],
        },
      },
    };
    expect(runOutputs(reason, data)).toEqual([
      { kind: "intent", id: intent.id, text: intent.description },
      { kind: "intent", id: undefined, text: "第二条探索" },
    ]);
    const error = "完整失败原因".repeat(30);
    expect(
      runOutputs(
        {
          ...run,
          status: "failed",
          attempts: [{ attempt: 1, status: "failed", error_detail: error }],
        },
        data,
      ),
    ).toEqual([{ kind: "error", text: error }]);
  });
  it("counts terminal runs without claiming the goal is complete", () => {
    const progress = runProgress([
      run,
      { ...run, status: "failed" },
      { ...run, status: "cancelled" },
      { ...run, status: "running", finished_at: undefined },
    ]);
    expect(progress).toMatchObject({
      total: 4,
      succeeded: 1,
      failed: 1,
      cancelled: 1,
      pending: 1,
      percent: 75,
      events: 12,
    });
    expect(progress.latest! - progress.started!).toBe(120000);
    expect(runProgress([])).toMatchObject({
      percent: 0,
      started: undefined,
      latest: undefined,
    });
  });
});
