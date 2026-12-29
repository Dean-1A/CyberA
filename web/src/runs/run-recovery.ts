import type { Run } from "../lib/types";

// Business retry Runs are distinct from attempts within one Dispatcher Run.
export function retryNumber(run: Pick<Run, "run_id">): number | undefined {
  const match = /\/retry-(\d+)$/.exec(run.run_id);
  if (!match) return undefined;
  const value = Number(match[1]);
  return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

export function retryLabel(run: Pick<Run, "run_id">): string | null {
  const number = retryNumber(run);
  return number === undefined ? null : `重试 #${number}`;
}

export function continuationLabel(run: Pick<Run, "run_id" | "resumed_from_session">): string | null {
  return run.resumed_from_session === true
    ? "已恢复原会话"
    : retryNumber(run) !== undefined ? "未确认续接" : null;
}
