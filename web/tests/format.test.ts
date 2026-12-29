import { describe, expect, it } from "vitest";
import { compact, formatTokenCount } from "../src/shared/lib/format";
import { formatDurationMs } from "../src/shared/lib/time";

describe("compact", () => {
  it("preserves short text and defaults to 64 characters", () => {
    expect(compact()).toBe("");
    expect(compact("hello", 5)).toBe("hello");
    expect(compact("x".repeat(65))).toBe("x".repeat(63) + "…");
  });

  it("reserves the last character for an ellipsis", () => {
    expect(compact("hello", 4)).toBe("hel…");
    expect(compact("hello", 1)).toBe("…");
  });
});

describe("formatting boundaries", () => {
  it("keeps token-count thresholds and one-decimal rounding", () => {
    expect(formatTokenCount(999)).toBe("999");
    expect(formatTokenCount(1000)).toBe("1.0k");
    expect(formatTokenCount(999999)).toBe("1000.0k");
    expect(formatTokenCount(1000000)).toBe("1.0M");
  });

  it("rounds durations before choosing seconds or minutes", () => {
    expect(formatDurationMs(undefined)).toBe("");
    expect(formatDurationMs(0)).toBe("");
    expect(formatDurationMs(-1)).toBe("");
    expect(formatDurationMs(1)).toBe("0s");
    expect(formatDurationMs(59499)).toBe("59s");
    expect(formatDurationMs(59500)).toBe("1m00s");
  });
});
