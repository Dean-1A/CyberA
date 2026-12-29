import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { mkdirSync, renameSync, writeFileSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";

type Limits = { max_seconds: number | null; max_turns: number | null };
export type YieldReason = "time_budget" | "max_turns" | "planner_stop" | "planner_checkpoint";

// The executor owns the attempt and hard-stop backstop. This extension owns the
// native model-turn boundary, and never records a business result on its behalf.
// Settlement's tool set (evidence reads and the frozen results) is the launch
// allowlist, not a filter here.
export function installBudget(pi: ExtensionAPI, resultAccepted: () => boolean) {
  const raw = process.env.AGENT_DISPATCHER_AGENT_BUDGET;
  if (!raw) return;
  const limits: Limits = JSON.parse(raw);
  for (const value of [limits.max_seconds, limits.max_turns]) {
    if (value !== null && (!Number.isSafeInteger(value) || value < 1)) {
      throw new Error("Invalid Agent execution budget");
    }
  }
  const path = process.env.AGENT_DISPATCHER_BUDGET_PATH;
  const nonce = process.env.AGENT_DISPATCHER_EXECUTION_NONCE;
  const runId = process.env.AGENT_DISPATCHER_RUN_ID;
  const attempt = Number(process.env.AGENT_DISPATCHER_ATTEMPT);
  if (!path || !nonce || !runId || !Number.isSafeInteger(attempt) || attempt < 1) {
    throw new Error("Missing attempt-scoped Agent budget identity");
  }
  let started: number | undefined;
  let waitStarted: number | undefined;
  let waitElapsed = 0;
  const waitDepth = { approval: 0, human: 0 };
  const waiting = () => waitDepth.approval + waitDepth.human > 0;
  let abortCurrent: (() => void) | undefined;
  let completed = 0;
  let reason: YieldReason | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  const settlement = process.env.AGENT_DISPATCHER_SETTLEMENT === "1";

  function elapsedSeconds() {
    return started === undefined ? 0 : Math.max(0, ((waitStarted ?? performance.now()) - started - waitElapsed) / 1000);
  }

  function armTimer() {
    if (timer) clearTimeout(timer);
    if (stopped || limits.max_seconds === null || started === undefined || waiting() || reason || resultAccepted()) return;
    timer = setTimeout(() => {
      if (requestYield("time_budget")) abortCurrent?.();
    }, Math.max(0, limits.max_seconds - elapsedSeconds()) * 1000);
    timer.unref();
  }

  // Count the union of all human waits, not their sum. A nested approval and
  // browser handoff can overlap; neither may reset the remaining time budget.
  function pause(kind: "approval" | "human") {
    if (stopped || started === undefined || reason || resultAccepted()) return () => {};
    if (!waiting()) {
      waitStarted = performance.now();
      if (timer) clearTimeout(timer);
    }
    if (waitDepth[kind]++ === 0) record(`${kind}_wait`);
    let resumed = false;
    return () => {
      if (resumed) return;
      resumed = true;
      const lastOfKind = --waitDepth[kind] === 0;
      if (!waiting()) {
        waitElapsed += performance.now() - waitStarted!;
        waitStarted = undefined;
      }
      if (lastOfKind) record(`${kind}_resume`);
      armTimer();
    };
  }

  function record(state: string) {
    const usage = {
      limits, turns_completed: completed,
      elapsed_seconds: elapsedSeconds(),
      yield_reason: resultAccepted() ? null : reason, settlement,
    };
    const record = {run_id: runId, attempt, nonce, usage};
    mkdirSync(dirname(path!), {recursive: true});
    writeFileSync(`${path}.tmp`, JSON.stringify(record), {mode: 0o600});
    renameSync(`${path}.tmp`, path!);
    // Pi's output guard redirects extension stdout; use a complete, bounded
    // NDJSON protocol record on fd 1, not console/stdout's guarded writer.
    writeSync(1, JSON.stringify({type: "dispatcher_budget", state, usage}) + "\n");
  }

  // All stop sources share this state and the single marker writer. The first
  // yield wins; shutdown and a late timer must preserve its cause and counters.
  function requestYield(cause: YieldReason): boolean {
    if (reason || resultAccepted()) return false;
    reason = cause;
    if (timer) clearTimeout(timer);
    record("yielded");
    return true;
  }

  pi.on("before_agent_start", (_event, ctx) => {
    if (started !== undefined) return; // auto-retry/compaction/steering is the SAME attempt
    started = performance.now();
    abortCurrent = () => ctx.abort();
    record("started");
    armTimer();
  });

  pi.on("message_end", (event, ctx) => {
    const m = event.message;
    if (reason && ctx.signal?.aborted && m.role === "assistant" && m.stopReason === "error"
        && m.errorMessage === "This operation was aborted") {
      return {message: {...m, stopReason: "aborted" as const}};
    }
  });

  // Register after the accepted-result handler so valid results win the race.
  pi.on("turn_end", (event, ctx) => {
    if (event.message.stopReason !== "error" && event.message.stopReason !== "aborted") completed += 1;
    if (resultAccepted()) {
      if (timer) clearTimeout(timer);
      record("finished");
      return;
    }
    if (!reason && !ctx.signal?.aborted && limits.max_turns !== null && completed >= limits.max_turns) {
      if (requestYield("max_turns")) ctx.abort();
    } else {
      record(reason ? "yielded" : "progress");
    }
  });

  pi.on("session_shutdown", () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    if (started !== undefined) record(reason ? "yielded" : "finished");
  });
  return Object.assign(requestYield, {
    pauseForApproval: () => pause("approval"),
    pauseForHumanLogin: () => pause("human"),
  });
}
