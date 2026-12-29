import type { BudgetUsage, Run, RunEvent } from "../lib/types";
import { eventBody } from "../domain/logic";
import { formatDurationMs } from "../shared/lib/time";

export function budgetReason(reason?: string | null): string {
  return (
    (
      {
        time_budget: "时间用尽",
        max_turns: "轮数用尽",
        planner_stop: "规划器停止此方向",
        planner_checkpoint: "交回规划器检查",
      } as Record<string, string>
    )[reason || ""] || ""
  );
}

export function runTurns(run: Run): string | undefined {
  const usage = run.budget;
  if (!usage) return undefined;
  const count =
    usage.limits.max_turns == null
      ? `${usage.turns_completed}`
      : `${usage.turns_completed} / ${usage.limits.max_turns}`;
  return `本次${run.settlement ? "收口" : "执行"} ${count} 轮`;
}

export function budgetTime(usage: BudgetUsage): string {
  const used = formatDurationMs(usage.elapsed_seconds * 1000);
  return `${used} / ${usage.limits.max_seconds == null ? "不限制" : formatDurationMs(usage.limits.max_seconds * 1000)}`;
}

type TurnGroup = {
  key: string;
  runId?: string;
  attempt?: number;
  turn?: number;
  events: RunEvent[];
};
export function groupTurns(events: RunEvent[]): TurnGroup[] {
  const groups: TurnGroup[] = [];
  const turns = new Map<string, TurnGroup>();
  for (const event of events) {
    const body = eventBody(event.content);
    if (event.kind === "think" && event.usage && body && typeof body === "object") {
      const counters = [
        "input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens",
      ] as const;
      const record = body as Record<string, unknown>;
      if (
        Object.keys(record).length === counters.length &&
        counters.every((key) => typeof record[key] === "number" && record[key] === event.usage?.[key])
      )
        continue;
    }
    if (
      event.kind === "phase" &&
      body &&
      typeof body === "object" &&
      ((body as Record<string, unknown>).phase === "usage" ||
        (body as Record<string, unknown>).phase === "model_request" ||
        ((body as Record<string, unknown>).phase === "agent_budget" &&
          (body as Record<string, unknown>).state !== "yielded"))
    )
      continue;
    if (event.turn_index == null) {
      groups.push({
        key: `event:${event.run_id}:${event.attempt}:${event.id ?? event.seq}`,
        events: [event],
      });
      continue;
    }
    const key = `${event.run_id}:${event.attempt}:${event.turn_index}`;
    let group = turns.get(key);
    if (!group) {
      group = {
        key,
        runId: event.run_id,
        attempt: event.attempt,
        turn: event.turn_index,
        events: [],
      };
      turns.set(key, group);
      groups.push(group);
    }
    group.events.push(event);
  }
  return groups;
}
