import { describe, it, expect } from "vitest";
import { runProgress, pairToolEvents } from "../src/domain/logic";
import { formatTokenCount } from "../src/shared/lib/format";
import { formatDateTime, formatDurationMs } from "../src/shared/lib/time";
import type { RunEvent } from "../src/lib/types";
const event = (
  seq: number,
  kind: string,
  call_id?: string,
  agent_id = "main",
): RunEvent => ({
  seq,
  kind,
  call_id,
  agent_id,
  tool_name: "bash",
  content: "{}",
  recorded_at: "",
});
describe("main tool timeline matching", () => {
  it("pairs interleaved calls by identity", () => {
    const rows = pairToolEvents([
      event(1, "tool_use", "a"),
      event(2, "tool_use", "b"),
      event(3, "tool_result", "b"),
      event(4, "tool_result", "a"),
    ]);
    expect(rows).toHaveLength(2);
    expect(rows[0].result?.seq).toBe(4);
    expect(rows[1].result?.seq).toBe(3);
  });
  it("does not reuse an already matched call for an id-less result", () => {
    const rows = pairToolEvents([
      event(1, "tool_use", "a"),
      event(2, "tool_result", "a"),
      event(3, "tool_result"),
    ]);
    expect(rows).toHaveLength(2);
    expect(rows[0].result?.seq).toBe(2);
  });
  it("never pairs different agents or unknown call ids", () => {
    expect(
      pairToolEvents([
        event(1, "tool_use", "a"),
        event(2, "tool_result", "a", "child"),
        event(3, "tool_result", "wrong"),
      ]),
    ).toHaveLength(3);
  });
  it("leaves source data intact and supports FIFO for historical events", () => {
    const source = [event(1, "tool_use"), event(2, "tool_result")];
    expect(pairToolEvents(source)[0].result?.seq).toBe(2);
    expect(source[0].result).toBeUndefined();
  });
});
describe("formatting helpers", () => {
  it("formats token counts like main", () => {
    expect(formatTokenCount(950)).toBe("950");
    expect(formatTokenCount(165300)).toBe("165.3k");
    expect(formatTokenCount(2800000)).toBe("2.8M");
    expect(formatTokenCount(undefined)).toBe("0");
  });
  it("formats durations like main", () => {
    expect(formatDurationMs(41000)).toBe("41s");
    expect(formatDurationMs(3661000)).toBe("61m01s");
    expect(formatDurationMs(null)).toBe("");
  });
});

describe("server timestamps without zone designator", () => {
  it("treats naive ISO strings as UTC, not local time", () => {
    // Attempt timestamps arrive without Z/+00:00; a local-time parse would
    // shift the displayed clock by the display timezone offset.
    const naive = formatDateTime("2026-09-14T10:00:00.123456");
    const aware = formatDateTime("2026-09-14T10:00:00.123456Z");
    expect(naive).toBe(aware);
  });
});

describe("runProgress start/latest share UTC normalization", () => {
  it("does not let naive attempt timestamps win the min by 8 hours", () => {
    const progress = runProgress([
      {
        run_id: "a",
        task_kind: "decide",
        status: "succeeded",
        event_count: 1,
        created_at: "2026-09-14T09:54:08.5+00:00",
        attempts: [
          {
            attempt: 1,
            status: "succeeded",
            started_at: "2026-09-14T09:54:08.6",
          },
        ],
      } as never,
    ]);
    // Both timestamps are the same moment; an 8h skew means naive won the min.
    expect(progress.latest! - progress.started!).toBeLessThan(60000);
  });
});
