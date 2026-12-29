import { compact } from "../shared/lib/format";
import { formatDurationMs, parseServerTime } from "../shared/lib/time";
import { fgsGraph, isPlanningRun } from "../investigation/fgs-presentation";
import type {
  Detail,
  Fact,
  GraphData,
  Intent,
  Run,
  RunEvent,
} from "../lib/types";

export const eventCursor = (event?: RunEvent) => event?.id ?? event?.seq ?? 0;
export function mergeRunEvents(previous: RunEvent[], next: RunEvent[]) {
  const events = new Map<number | string, RunEvent>();
  for (const event of [...previous, ...next])
    events.set(event.id ?? `${event.attempt || 1}:${event.seq}`, event);
  return [...events.values()].sort((a, b) => eventCursor(a) - eventCursor(b));
}

export function runFact(run: Run, intent: Intent | undefined, facts: Fact[]) {
  if (!run.task_kind.endsWith("_conclude") || run.status !== "succeeded")
    return undefined;
  return facts.find((fact) => fact.id === intent?.to);
}

export interface RunOutput {
  kind: "fact" | "intent" | "error" | "summary";
  id?: string;
  text: string;
  evidence?: string;
}

export function runOutputs(
  run: Run,
  data: Pick<Detail, "intents" | "facts">,
): RunOutput[] {
  if (run.status === "failed") {
    const error = run.attempts
      ?.filter((a) => !!a.error_detail)
      .at(-1)?.error_detail;
    return [
      {
        kind: "error",
        text: error ? String(error) : "执行失败，未记录错误详情。",
      },
    ];
  }
  if (run.status !== "succeeded") return [];
  const fact = runFact(
    run,
    data.intents?.find((i) => i.id === run.work_ref),
    data.facts || [],
  );
  if (fact)
    return [
      { kind: "fact", id: fact.id, text: fact.claim, evidence: fact.evidence },
    ];
  if (run.result?.tool_name === "create_intents") {
    return (run.result.arguments.intents || []).map((planned) => ({
      kind: "intent",
      id: data.intents?.find(
        (i) =>
          i.description === planned.description &&
          sameFacts(i.from_facts, planned.from_facts),
      )?.id,
      text: planned.description,
    }));
  }
  if (
    run.result?.tool_name === "finish_decide" &&
    typeof run.result.arguments.summary === "string"
  )
    return [
      { kind: "summary", id: "Decide", text: run.result.arguments.summary },
    ];
  return [];
}

export function runProgress(runs: Run[]) {
  const times = runs
    .flatMap((r) => [
      r.created_at,
      r.finished_at,
      ...(r.attempts || []).flatMap((a) => [a.started_at, a.finished_at]),
    ])
    .map((t) => parseServerTime(t))
    .filter((t): t is number => t !== null);
  const count = (status: string) =>
    runs.filter((r) => r.status === status).length;
  const succeeded = count("succeeded"),
    failed = count("failed"),
    cancelled = count("cancelled");
  const settled = succeeded + failed + cancelled + count("yielded");
  return {
    total: runs.length,
    succeeded,
    failed,
    cancelled,
    pending: runs.length - settled,
    percent: runs.length ? Math.round((settled / runs.length) * 100) : 0,
    started: times.length ? Math.min(...times) : undefined,
    latest: times.length ? Math.max(...times) : undefined,
    events: runs.reduce((sum, r) => sum + r.event_count, 0),
  };
}

export const sameFacts = (a: string[] = [], b: string[] = []) =>
  [...a].sort().join("\0") === [...b].sort().join("\0");
export const activeGoal = (data: Detail) =>
  data.goals?.find((g) => g.id === data.active_goal_id) || data.goals?.at(-1);
const TERMINAL_RUN = new Set(["succeeded", "failed", "cancelled", "yielded"]);
export function liveRuns(runs: Run[]) {
  return runs.filter((run) => !TERMINAL_RUN.has(run.status));
}
const TERMINAL_PROJECT = new Set(["completed", "failed", "timed_out"]);
export const isProjectTerminal = (status: string | null | undefined) =>
  TERMINAL_PROJECT.has(status || "");
export const shouldPollProject = (status: string | null | undefined) =>
  status !== "paused" && !isProjectTerminal(status);
export interface PhaseLabel {
  kind: "reason" | "explore" | "bootstrap" | "wrapup";
  text: string;
}
// Phases coexist: a reserved Decide slot (project_limit >= 2) and heartbeat
// Reasons run while executors are live, so every phase is assessed, not the
// first hit.
export function livePhaseLabels(runs: Run[]): PhaseLabel[] {
  const live = liveRuns(runs);
  const phases: PhaseLabel[] = [];
  const reason = live.find(isPlanningRun);
  if (reason) {
    phases.push({
      kind: "reason",
      text:
        reason.task_kind === "decide"
          ? "Decide 规划中"
          : reason.reason_cause === "heartbeat"
            ? "Reason 巡检"
            : reason.reason_cause === "idle"
              ? "Reason 无工作兜底"
              : "Reason 规划中",
    });
  }
  const explore = live.filter(
    (run) =>
      run.task_kind === "explore" ||
      run.task_kind === "explore_conclude" ||
      run.task_kind === "execute" ||
      run.task_kind === "execute_conclude",
  );
  if (explore.length)
    phases.push({
      kind: "explore",
      text: explore.some((run) => run.task_kind.startsWith("execute"))
        ? `Execute · ${explore.length}`
        : explore.length === 1
          ? "Explore 执行中"
          : `Explore · ${explore.length}`,
    });
  if (
    live.some(
      (run) =>
        run.task_kind === "bootstrap" || run.task_kind === "bootstrap_conclude",
    )
  )
    phases.push({ kind: "bootstrap", text: "Bootstrap 侦察中" });
  const waiting = runs.filter(
    (run) =>
      run.status === "yielded" &&
      !isPlanningRun(run) &&
      !run.task_kind.endsWith("_conclude") &&
      !runs.some(
        (child) =>
          child.task_kind.endsWith("_conclude") &&
          child.parent_run_ids?.includes(run.run_id),
      ),
  );
  if (waiting.length) phases.push({ kind: "wrapup", text: "交接等待收口" });
  return phases;
}
export function planningRun(intent: Intent, runs: Run[]) {
  if (intent.created_by_run_id)
    return runs.find((run) => run.run_id === intent.created_by_run_id);
  // Ported from main: match the actual create_intents result, not an invented node.
  return runs.find(
    (run) =>
      run.result?.tool_name === "create_intents" &&
      run.result.arguments.intents?.some(
        (candidate) =>
          candidate.description === intent.description &&
          sameFacts(candidate.from_facts, intent.from_facts),
      ),
  );
}
export function cyberGraph(
  data: Detail,
  runs: Run[],
  showTrace = false,
): GraphData {
  return fgsGraph(data, runs, showTrace);
}
export function goalDecisionRun(intent: Intent | undefined, runs: Run[]) {
  if (intent?.to !== "goal") return undefined;
  if (intent.created_by_run_id)
    return runs.find((run) => run.run_id === intent.created_by_run_id);
  // 完成判定 Intent 是 complete_goal 的产物，Reason 本身没有该 Intent 的 work_ref。
  const matches = runs.filter(
    (run) =>
      run.task_kind === "reason" &&
      run.result?.tool_name === "complete_goal" &&
      run.result.arguments.description === intent.description &&
      sameFacts(run.result.arguments.from_facts, intent.from_facts),
  );
  return matches.length === 1 ? matches[0] : undefined;
}
export function intentRunContext(intent: Intent, runs: Run[]) {
  const planning = planningRun(intent, runs);
  const session = runs
    .filter((run) => run.work_ref === intent.id)
    .sort((a, b) => (a.created_at || "").localeCompare(b.created_at || ""));
  const outcome = intent.concluded_at
    ? runs
        .filter(
          (run) =>
            run.task_kind === "reason" &&
            run.run_id !== planning?.run_id &&
            !!run.created_at &&
            run.created_at >= intent.concluded_at!,
        )
        .sort((a, b) =>
          (a.created_at || "").localeCompare(b.created_at || ""),
        )[0]
    : undefined;
  return { planning, session, outcome };
}

// Main branch pairRuntimeToolRows, adapted to Dispatcher kind/seq. Never pair
// across agent tracks or known, different call ids. Missing-id legacy rows use FIFO.
export function pairToolEvents(events: RunEvent[]): RunEvent[] {
  const rows: RunEvent[] = [];
  const pending: RunEvent[] = [];
  for (const event of events) {
    if (event.kind === "tool_use") {
      const row = { ...event };
      rows.push(row);
      pending.push(row);
      continue;
    }
    if (
      event.kind === "tool_result" ||
      (event.kind === "error" && event.tool_name)
    ) {
      const index = pending.findIndex(
        (call) =>
          (call.agent_id || "") === (event.agent_id || "") &&
          (call.parent_id || "") === (event.parent_id || "") &&
          (event.call_id
            ? call.call_id === event.call_id
            : !event.tool_name ||
              event.tool_name === "tool" ||
              call.tool_name === event.tool_name),
      );
      if (index >= 0) {
        pending.splice(index, 1)[0].result = event;
        continue;
      }
    }
    rows.push({ ...event });
  }
  return rows;
}
export function eventBody(content: string): unknown {
  try {
    return JSON.parse(content);
  } catch {
    return content;
  }
}

// ---- Visual-language helpers ----

export function statusEventView(event: RunEvent) {
  if (event.kind !== "status") return null;
  const body = eventBody(event.content);
  const record =
    body && typeof body === "object" ? (body as Record<string, unknown>) : {};
  const outcome = String(record.outcome || "");
  const duration = formatDurationMs(Number(record.duration_ms));
  const text = duration ? `耗时 ${duration}` : undefined;
  if (outcome === "committed")
    return { title: "已提交", marker: "✓", dot: "dot-result", text };
  if (outcome === "cancelled")
    return { title: "已取消", marker: "·", dot: "dot-resume", text };
  if (outcome === "failed")
    return { title: "失败", marker: "!", dot: "dot-error", text };
  return { title: "状态", marker: "·", dot: "dot-result", text };
}

export const intentClosed = (intent: Intent) =>
  intent.execution
    ? !!intent.concluded_at
    : !!(intent.to || intent.concluded_at);

export const intentStatusClass = (intent: Intent) =>
  intent.execution?.abandoned || intent.execution?.awaiting_replan
    ? "is-idle"
    : intentClosed(intent)
      ? "is-ok"
      : intent.worker
        ? "is-busy"
        : "is-idle";

// The model that established the current context (last run with a model).
export function contextModel(runs: Run[]) {
  for (let i = runs.length - 1; i >= 0; i -= 1)
    if (runs[i].model) return runs[i].model;
  return undefined;
}

export function toolDescription(event: RunEvent): string {
  const body = eventBody(event.content);
  if (!body || typeof body !== "object") return compact(event.content, 130);
  const args = body as Record<string, unknown>;
  const text =
    ([
      "command",
      "cmd",
      "description",
      "query",
      "pattern",
      "file_path",
      "path",
      "url",
      "prompt",
    ]
      .map((k) => args[k])
      .find((v) => typeof v === "string") as string) ||
    event.tool_name ||
    "Tool";
  return compact(
    text
      .replace(
        /(authorization\s*:\s*(?:bearer\s+)?|(?:token|password|secret)\s*[=:]\s*)[^\s'"]+/gi,
        "$1••••",
      )
      .replace(/\s+/g, " "),
    130,
  );
}
