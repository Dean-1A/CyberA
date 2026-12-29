import { describe, expect, it } from "vitest";
import { livePhaseLabels } from "../src/domain/logic";
import { budgetReason, groupTurns } from "../src/runs/trajectory-turns";
import type { Run, RunEvent } from "../src/lib/types";

const at = (seq: number, extra: Partial<RunEvent> = {}): RunEvent => ({
  seq,
  kind: extra.kind || "think",
  content: extra.content || "observed",
  run_id: extra.run_id || "a-03",
  attempt: extra.attempt || 1,
  turn_index: extra.turn_index === undefined ? 1 : extra.turn_index,
  recorded_at: extra.recorded_at || "2026-09-11T00:00:00Z",
  ...extra,
});

describe("simulated timeline replay", () => {
  it("groups a long bash turn and surfaces time-budget wrap-up", () => {
    const events = [
      at(0, {
        kind: "phase",
        turn_index: null,
        content: JSON.stringify({ phase: "agent_budget", state: "started" }),
      }),
      at(1, { kind: "think", turn_index: 1 }),
      at(2, {
        kind: "tool_use",
        tool_name: "bash",
        call_id: "curl",
        turn_index: 1,
      }),
      at(3, {
        kind: "tool_result",
        tool_name: "bash",
        call_id: "curl",
        turn_index: 1,
      }),
      at(4, {
        kind: "phase",
        turn_index: null,
        content: JSON.stringify({
          phase: "agent_budget",
          state: "yielded",
          yield_reason: "time_budget",
        }),
      }),
    ];
    const groups = groupTurns(events);
    expect(
      groups.some((group) =>
        group.events.some((event) => event.tool_name === "bash"),
      ),
    ).toBe(true);
    expect(budgetReason("time_budget")).toBe("时间用尽");
  });

  it("keeps a blocked recovery as planner checkpoint, not a failure", () => {
    expect(budgetReason("planner_checkpoint")).toBe("交回规划器检查");
    const runs = [
      {
        run_id: "a-13",
        status: "yielded",
        task_kind: "execute",
        event_count: 0,
        parent_run_ids: [],
      } as Run,
    ];
    expect(livePhaseLabels(runs).map((phase) => phase.text)).toEqual([
      "交接等待收口",
    ]);
  });

  it("does not invent rounds for a delayed live tool call", () => {
    const events = [
      at(0, {
        kind: "tool_use",
        tool_name: "record_fact",
        turn_index: null,
        run_id: "b-03",
      }),
      at(1, {
        kind: "phase",
        turn_index: null,
        run_id: "b-03",
        content: JSON.stringify({
          phase: "agent_control",
          kind: "steer",
          state: "applied",
        }),
      }),
    ];
    const groups = groupTurns(events);
    expect(groups.every((group) => group.turn == null)).toBe(true);
  });

  it("keeps model diagnostics in raw logs rather than the work trajectory", () => {
    const diagnostics = [
      "started", "headers", "provider_event", "complete", "transport_error", "model_error",
    ].map((state, seq) => at(seq, {
      kind: "phase",
      content: JSON.stringify({ phase: "model_request", state, request_id: "request-1" }),
      is_error: state.endsWith("error"),
    }));
    const error = at(7, { kind: "error", content: "Provider finish_reason: content_filter", is_error: true });
    const events = [...diagnostics, at(6), error];
    const visible = groupTurns(events).flatMap((group) => group.events);
    expect(visible.map((event) => event.kind)).toEqual(["think", "error"]);
    expect(visible[1]).toBe(error);
    expect(events).toHaveLength(8); // Raw diagnostics remain available for troubleshooting.
    expect(groupTurns(diagnostics)).toEqual([]);
  });

  it("hides usage bookkeeping, including historical think events, without losing tokens", () => {
    const usage = { input_tokens: 388, output_tokens: 323, cache_read_tokens: 35392, cache_write_tokens: 0 };
    const legacy = at(1, { content: JSON.stringify(usage), usage });
    const current = at(2, { kind: "phase", content: JSON.stringify({ phase: "usage" }), usage });
    const reasoning = at(3, { content: "inspect source", usage });
    const jsonReasoning = at(4, { content: JSON.stringify({ ...usage, explanation: "token analysis" }), usage });
    const noUsage = at(5, { content: JSON.stringify(usage) });
    const events = [legacy, current, reasoning, jsonReasoning, noUsage];
    expect(groupTurns(events).flatMap((group) => group.events)).toEqual([reasoning, jsonReasoning, noUsage]);
    expect(groupTurns([legacy, current])).toEqual([]);
    expect(legacy.usage).toEqual(usage);
    expect(current.usage).toEqual(usage);
    expect(events).toHaveLength(5);
  });

  it("labels heartbeat Reason separately from ordinary planning", () => {
    const runs = [
      {
        run_id: "r",
        status: "pending",
        task_kind: "reason",
        reason_cause: "heartbeat",
      } as Run,
    ];
    expect(livePhaseLabels(runs).map((phase) => phase.text)).toEqual([
      "Reason 巡检",
    ]);
  });

  it("shows planning and executor counts together when both are live", () => {
    const runs = [
      { run_id: "d", status: "running", task_kind: "decide" } as Run,
      { run_id: "e1", status: "running", task_kind: "execute" } as Run,
      { run_id: "e2", status: "queued", task_kind: "execute" } as Run,
    ];
    expect(livePhaseLabels(runs)).toEqual([
      { kind: "reason", text: "Decide 规划中" },
      { kind: "explore", text: "Execute · 2" },
    ]);
  });
});
