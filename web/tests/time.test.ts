import { afterEach, describe, expect, it } from "vitest";
import {
  formatDate,
  formatDateTime,
  formatTime,
  parseServerTime,
  spanDurationMs,
} from "../src/shared/lib/time";

const originalTimezone = process.env.TZ;
afterEach(() => {
  if (originalTimezone === undefined) delete process.env.TZ;
  else process.env.TZ = originalTimezone;
});

describe.each(["UTC", "Asia/Shanghai", "America/Los_Angeles"])(
  "trajectory times with browser timezone %s",
  (timezone) => {
    it("interprets timezone-less API timestamps as UTC", () => {
      process.env.TZ = timezone;
      for (const value of [
        "2026-09-14T09:17:38.668250",
        "2026-09-14 09:17:38.668250",
        "2026-09-14T09:17:38",
      ]) {
        expect(formatTime(value)).toBe("17:17:38");
      }
    });

    it("preserves explicit timezones and epoch timestamps", () => {
      process.env.TZ = timezone;
      for (const value of [
        "2026-09-14T09:17:38.668250Z",
        "2026-09-14T09:17:38+00:00",
        "2026-09-14T17:17:38+08:00",
        Date.UTC(2026, 8, 14, 9, 17, 38),
      ]) {
        expect(formatTime(value)).toBe("17:17:38");
      }
    });

    it("rolls the date over and calculates mixed-format durations", () => {
      process.env.TZ = timezone;
      const naive = "2026-09-14T20:01:02";
      expect(formatDate(naive)).toBe(formatDate(`${naive}Z`));
      expect(formatDateTime(naive)).toBe(formatDateTime("2026-09-15T04:01:02+08:00"));
      expect(spanDurationMs("2026-09-14T09:17:38", "2026-09-14T17:18:38+08:00")).toBe(60_000);
    });
  },
);

it("keeps missing and invalid times empty", () => {
  for (const value of [undefined, null, "", "invalid"]) {
    expect(parseServerTime(value)).toBeNull();
    expect(formatDate(value)).toBe("—");
    expect(formatTime(value)).toBe("—");
    expect(formatDateTime(value)).toBe("—");
  }
  expect(spanDurationMs("invalid", "2026-09-14T09:17:38Z")).toBeNull();
});
