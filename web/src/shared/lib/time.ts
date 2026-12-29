export function formatDurationMs(ms?: number | null) {
  if (!ms || ms < 0) return "";
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m${String(seconds % 60).padStart(2, "0")}s`;
}

const DISPLAY_TZ = "Asia/Shanghai";

// Server timestamps are UTC, but attempt fields arrive without a zone
// designator; a naive parse would read them as local time and shift times
// and durations by the display timezone offset.
export function parseServerTime(value?: string | null): number | null {
  if (!value) return null;
  const normalized = /(Z|[+-]\d\d:?\d\d)$/.test(value) ? value : value + "Z";
  const time = Date.parse(normalized.replace(" ", "T"));
  return Number.isFinite(time) ? time : null;
}

function displayDate(value?: string | number | null) {
  if (value == null || value === "") return null;
  if (typeof value === "number") {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  const time = parseServerTime(value);
  return time === null ? null : new Date(time);
}

export function formatTime(value?: string | number | null) {
  const date = displayDate(value);
  return date
    ? date.toLocaleTimeString("zh-CN", {
        hour12: false,
        timeZone: DISPLAY_TZ,
      })
    : "—";
}

export function formatDateTime(value?: string | number | null) {
  const date = displayDate(value);
  return date
    ? date.toLocaleString("zh-CN", { hour12: false, timeZone: DISPLAY_TZ })
    : "—";
}

/** Month, day and minute: dense table cells where the year is implied. */
export function formatShortDateTime(value?: string | number | null) {
  const date = displayDate(value);
  return date
    ? date.toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
        timeZone: DISPLAY_TZ,
      })
    : "—";
}

export function formatDate(value?: string | number | null) {
  const date = displayDate(value);
  return date
    ? date.toLocaleDateString("zh-CN", {
        year: "2-digit",
        month: "2-digit",
        day: "2-digit",
        timeZone: DISPLAY_TZ,
      })
    : "—";
}

export function spanDurationMs(from?: string, to?: string) {
  const start = parseServerTime(from);
  const end = parseServerTime(to);
  return start === null || end === null ? null : end - start;
}
