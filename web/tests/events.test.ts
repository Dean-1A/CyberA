import { describe, expect, it } from "vitest";
import { eventCursor, mergeRunEvents } from "../src/domain/logic";
import type { RunEvent } from "../src/lib/types";

const event: RunEvent = {
  id: 9001,
  seq: 1,
  attempt: 1,
  kind: "think",
  content: "first",
  recorded_at: "2026-06-01T08:00:00Z",
};
describe("trajectory cursors", () => {
  it("uses the database cursor, not the attempt-local sequence", () => {
    expect(eventCursor(event)).toBe(9001);
    expect(eventCursor({ ...event, id: undefined })).toBe(1);
    expect(eventCursor()).toBe(0);
  });
  it("retains identical seq values from different attempts and deduplicates overlap", () => {
    const retry = { ...event, id: 9100, attempt: 2, content: "retry" };
    const result = mergeRunEvents([event], [event, retry]);
    expect(result).toEqual([event, retry]);
    expect(eventCursor(result.at(-1))).toBe(9100);
  });
  it("supports fixtures without database ids without collapsing retry events", () => {
    const first = { ...event, id: undefined };
    const retry = { ...first, attempt: 2 };
    expect(mergeRunEvents([first], [first, retry])).toHaveLength(2);
  });
});
