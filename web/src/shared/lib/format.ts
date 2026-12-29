export const compact = (s = "", max = 64) =>
  s.length > max ? s.slice(0, max - 1) + "…" : s;

export function formatTokenCount(value: number | undefined) {
  const n = Number(value) || 0;
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1_000) return (n / 1_000).toFixed(1) + "k";
  return String(n);
}
