import { describe, expect, it } from "vitest";
import {
  defaultAgentRuntime,
  normalizeAgentRuntime,
} from "../src/models/model-settings-api";
import { groupTurns, runTurns } from "../src/runs/trajectory-turns";
import { intentClosed, liveRuns } from "../src/domain/logic";
import type { Run, RunEvent, Intent } from "../src/lib/types";

const event = (seq: number, extra: Partial<RunEvent> = {}): RunEvent => ({
  seq,
  kind: "think",
  content: "observed",
  run_id: "r1",
  attempt: 1,
  turn_index: 1,
  recorded_at: "2026-09-11T00:00:00Z",
  ...extra,
});

describe("Agent budgets", () => {
  it("keeps explicit cleared dimensions null and never emits bootstrap", () => {
    const value = defaultAgentRuntime();
    expect("bootstrap" in value.scenarios.dast).toBe(false);
    value.scenarios.dast.explore = { max_seconds: null, max_turns: null };
    const withLegacyExtra = JSON.parse(JSON.stringify(value));
    withLegacyExtra.scenarios.dast.bootstrap = { max_seconds: 1200, max_turns: 100 };
    withLegacyExtra.scenarios.dast.unknown_stage = { max_seconds: 10, max_turns: 1 };
    const restored = normalizeAgentRuntime(withLegacyExtra);
    expect(restored.scenarios.dast.explore).toEqual({
      max_seconds: null,
      max_turns: null,
    });
    expect(restored.scenarios.dast.reason).toEqual({
      max_seconds: 180,
      max_turns: 20,
    });
    expect(restored.scenarios.dast.conclude).toEqual({
      max_seconds: 90,
      max_turns: 5,
    });
    expect(Object.keys(restored.scenarios.dast).sort()).toEqual([
      "conclude",
      "explore",
      "project_timeout_seconds",
      "reason",
    ]);
    expect("bootstrap" in restored.scenarios.dast).toBe(false);
  });
  it("defaults missing DAST settings to shared budgets and preserves configured limits", () => {
    const legacy = JSON.parse(JSON.stringify(defaultAgentRuntime()));
    delete legacy.scenarios.dast;
    const restored = normalizeAgentRuntime(legacy);
    expect("bootstrap" in restored.scenarios.dast).toBe(false);
    expect(restored.scenarios.dast.explore).toEqual({
      max_seconds: 1200,
      max_turns: 100,
    });
    restored.scenarios.dast.explore = {
      max_seconds: 42,
      max_turns: 9,
    };
    expect(normalizeAgentRuntime(restored).scenarios.dast.explore).toEqual({
      max_seconds: 42,
      max_turns: 9,
    });
    expect(legacy.scenarios.dast).toBeUndefined();
  });
  it("groups multiple tools into one round and keeps resumed attempts separate", () => {
    const rows = [
      event(0),
      event(1, { kind: "tool_use", call_id: "a" }),
      event(2, { kind: "tool_use", call_id: "b" }),
      event(3, { kind: "phase", turn_index: null }),
      event(4, { attempt: 2 }),
      event(5, { run_id: "r2" }),
    ];
    const groups = groupTurns(rows);
    expect(groups).toHaveLength(4);
    expect(groups[0].events).toHaveLength(3);
    expect(groups[1].turn).toBeUndefined();
    expect(groups[2].attempt).toBe(2);
    expect(groups[3].runId).toBe("r2");
  });
  it("does not invent round counts for historical events", () => {
    expect(
      groupTurns([event(0, { turn_index: null })])[0].turn,
    ).toBeUndefined();
    expect(runTurns({ run_id: "r1" } as Run)).toBeUndefined();
  });
  it("uses the budget's round count, not event count", () => {
    const run = {
      run_id: "r1",
      event_count: 200,
      status: "yielded",
      budget: {
        limits: { max_seconds: null, max_turns: 100 },
        turns_completed: 12,
        elapsed_seconds: 30,
        settlement: false,
      },
    } as Run;
    expect(runTurns(run)).toBe("本次执行 12 / 100 轮");
    expect(liveRuns([run])).toEqual([]);
  });
  it("round-trips exact project_timeout_seconds without precision loss", () => {
    for (const seconds of [null, 60, 179, 180, 1440, 3600, 3700]) {
      const runtime = defaultAgentRuntime();
      runtime.scenarios.dast.project_timeout_seconds = seconds;
      expect(
        normalizeAgentRuntime(runtime).scenarios.dast.project_timeout_seconds,
      ).toBe(seconds);
    }
  });
  it("keeps a partial fact's Intent open while awaiting replanning", () => {
    const intent = {
      id: "i1",
      to: "f1",
      execution: { awaiting_replan: true },
      created_at: "2026-09-11",
    } as Intent;
    expect(intentClosed(intent)).toBe(false);
  });
});
