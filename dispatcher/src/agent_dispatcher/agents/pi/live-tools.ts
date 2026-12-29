import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { UntrustedBoundary } from "./untrusted-boundary.ts";
import { writeSync } from "node:fs";

type Tool = {name: string; description: string; input_schema: Record<string, unknown>};
type Budget = {pauseForHumanLogin(): () => void};
type HumanWait = {
  kind: "human_login" | "operator_question"; request_id: string; run_id: string; attempt: number;
  expires_at: number; poll_after_seconds: 2;
};
const NO_ACCOUNT_NOTE = "The user has no account for this project (operator_no_account). Skip login and continue anonymous testing; authenticated checks remain unverified. Do not request login again unless the user explicitly allows retry.";
const MAX_WAIT_MS = 1_800_000;
const POLL_MS = 2_000;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:/~-]{0,255}$/;

/** Pi composes nested-agent ids with "|", which the callback contract forbids. */
const normalizeCallId = (id: string) => id.replace(/[^A-Za-z0-9._:/~-]+/g, "-");
const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const cancelled = () => new Error("Human login wait cancelled");
function checkAbort(signal: AbortSignal) {
  if (signal.aborted) throw cancelled();
}

/** Only business/argument rejections carry model-visible details, not auth errors. */
async function toolRejection(response: Response, name: string): Promise<Error> {
  let detail = "";
  if (response.status === 409 || response.status === 422) {
    try {
      let value: unknown = JSON.parse((await response.text()).slice(0, 8000));
      // The gateway can wrap the business server's JSON detail in a string.
      for (let depth = 0; depth < 2; depth++) {
        if (!object(value) || !Object.hasOwn(value, "detail")) break;
        value = value.detail;
        if (typeof value === "string") {
          try { value = JSON.parse(value); } catch { break; }
        }
      }
      if (typeof value === "string") detail = value;
      else if (object(value) && typeof value.message === "string") detail = value.message;
      else if (Array.isArray(value)) detail = JSON.stringify(value);
    } catch { /* A malformed rejection still reports the HTTP status. */ }
  } else {
    void response.body?.cancel().catch(() => {});
  }
  return new Error(`Live tool ${name}: HTTP ${response.status}${detail ? `: ${detail.slice(0, 4000)}` : ""}`);
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(cancelled()); return; }
    const abort = () => { clearTimeout(timer); reject(cancelled()); };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, ms);
    signal.addEventListener("abort", abort, {once: true});
  });
}

// Worker-local liveness only: fixed, bounded protocol records keep configured
// idle watchdogs alive; no response body, URLs or credentials reach stdout.
function heartbeat(wait: HumanWait) {
  const record = (state: "waiting" | "resumed" | "stopped") => writeSync(1,
    JSON.stringify({type: "dispatcher_human_wait", state, request_id: wait.request_id, attempt: wait.attempt}) + "\n");
  let timer: ReturnType<typeof setTimeout>;
  const tick = () => {
    record("waiting");
    timer = setTimeout(tick, 10_000);
    timer.unref();
  };
  tick();
  let stopped = false;
  return (resumed: boolean) => {
    if (stopped) return;
    stopped = true;
    clearTimeout(timer);
    record(resumed ? "resumed" : "stopped");
  };
}

function marker(value: unknown, runId: string | undefined, attempt: number): HumanWait {
  if (!object(value) || (value.kind !== "human_login" && value.kind !== "operator_question")
      || typeof value.request_id !== "string" || !ID.test(value.request_id)
      || !runId || value.run_id !== runId || value.attempt !== attempt
      || typeof value.expires_at !== "number" || !Number.isFinite(value.expires_at)
      || value.expires_at * 1000 <= Date.now()
      || value.expires_at * 1000 - Date.now() > MAX_WAIT_MS
      || value.poll_after_seconds !== 2) {
    throw new Error("Invalid human wait capability");
  }
  return value as HumanWait;
}

function handoffResult(
  wait: Pick<HumanWait, "request_id" | "run_id" | "attempt" | "expires_at">,
  status: string,
  answer?: string,
) {
  if (status === "answered") {
    return JSON.stringify({
      request_id: wait.request_id, run_id: wait.run_id, attempt: wait.attempt,
      status, pending: false, expires_at: wait.expires_at,
      answer: typeof answer === "string" ? answer : "",
    });
  }
  return JSON.stringify({request_id: wait.request_id, run_id: wait.run_id, attempt: wait.attempt,
    status, pending: false, expires_at: wait.expires_at,
    note: status === "submitted"
      ? "Account saved. Read profiles and open a login session. Continue verify to check login; login is not yet verified."
      : "Human returned browser control. Continue verify to check login; login is not yet verified."});
}

async function waitForHuman(wait: HumanWait, base: string, token: string, signal: AbortSignal) {
  // Only the locally configured, worker-token-scoped endpoint is trusted. No
  // response-supplied URL is followed, including HTTP redirects.
  const url = `${base}/tool-waits/${encodeURIComponent(wait.request_id)}?attempt=${wait.attempt}`;
  const deadline = wait.expires_at * 1000;
  // The monotonic cap also bounds waiting if the wall clock moves backwards.
  const end = performance.now() + Math.min(MAX_WAIT_MS, deadline - Date.now());
  const remaining = () => Math.min(deadline - Date.now(), end - performance.now());
  while (remaining() > 0) {
    await sleep(Math.min(POLL_MS, remaining()), signal);
    checkAbort(signal);
    if (remaining() <= 0) break;
    let response: Response;
    let text: string;
    try {
      response = await fetch(url, {
        headers: {Authorization: `Bearer ${token}`}, redirect: "error",
        signal: AbortSignal.any([signal, AbortSignal.timeout(Math.max(1, Math.ceil(Math.min(5000, remaining()))))]),
      });
    } catch {
      checkAbort(signal);
      continue; // transient network failure/5s timeout, never extend the deadline
    }
    checkAbort(signal);
    if (remaining() <= 0) break;
    if (!response.ok) {
      // Never turn a 401/403/404/409 with a slow/broken body into a retriable
      // network error, and do not read sensitive error bodies at all.
      void response.body?.cancel().catch(() => {});
      if (response.status >= 500 && response.status <= 599) continue;
      throw new Error(`Human login wait failed: HTTP ${response.status}`);
    }
    try {
      // The per-request timeout also covers reading the body.
      text = await response.text();
    } catch {
      checkAbort(signal);
      continue;
    }
    checkAbort(signal);
    if (remaining() <= 0) break;
    let current: unknown;
    try { current = JSON.parse(text); } catch { throw new Error("Invalid human login wait response"); }
    if (!object(current) || current.request_id !== wait.request_id || current.run_id !== wait.run_id
        || current.attempt !== wait.attempt || current.expires_at !== wait.expires_at
        || typeof current.status !== "string" || typeof current.pending !== "boolean") {
      throw new Error("Human login wait identity mismatch");
    }
    if (current.status === "cancelled" && current.pending === false && current.reason === "operator_no_account") {
      throw new Error(NO_ACCOUNT_NOTE);
    }
    if (wait.kind === "operator_question" && current.status === "answered" && current.pending === false) {
      return handoffResult(wait, current.status, typeof current.answer === "string" ? current.answer : "");
    }
    if ((current.status === "handed_back" || current.status === "submitted") && current.pending === false) {
      // Handoff returns control, NOT proof of login. Do not forward cookies,
      // credentials, arbitrary notes, or the original pending result to Pi.
      return handoffResult(wait, current.status);
    }
    if ((current.status !== "pending" && current.status !== "submitting") || current.pending !== true) {
      throw new Error("Human login wait ended without handoff");
    }
  }
  throw new Error("Human login wait expired");
}

export function installLiveTools(pi: ExtensionAPI, budget?: Budget, boundary?: UntrustedBoundary) {
  const raw = process.env.AGENT_DISPATCHER_LIVE_TOOLS;
  if (!raw) return;
  const tools: Tool[] = JSON.parse(raw);
  const base = process.env.AGENT_DISPATCHER_WORKER_BASE_URL?.replace(/\/+$/, "");
  const token = process.env.AGENT_DISPATCHER_WORKER_TOKEN;
  const runId = process.env.AGENT_DISPATCHER_RUN_ID;
  const attempt = Number(process.env.AGENT_DISPATCHER_ATTEMPT);
  if (!base || !token || !Number.isSafeInteger(attempt) || attempt < 1) throw new Error("Missing scoped live-tool capability");
  const shutdown = new AbortController();
  pi.on("session_shutdown", () => shutdown.abort());
  let gate: Promise<void> | undefined;
  let failedWait = false;
  const failedBatch = () => ({block: true as const, reason: "Human login did not complete; remaining tools in this batch are blocked. Reassess after the tool error."});
  // Do not abort here: the normal turn_end control handler must still be able
  // to account/ack planner stop/checkpoint. Only discard this batch's stale
  // planned actions; the next model turn may report the gap or replan safely.
  pi.on("turn_start", () => { failedWait = false; });
  pi.on("tool_call", async (_event, ctx) => {
    if (failedWait) return failedBatch();
    if (!gate) return;
    const signal = ctx.signal ? AbortSignal.any([ctx.signal, shutdown.signal]) : shutdown.signal;
    try {
      await barrier(gate, signal);
      if (failedWait) return failedBatch();
    } catch {
      return {block: true, reason: "Human login wait cancelled"};
    }
  });
  for (const tool of tools) {
    pi.registerTool({
      name: tool.name, label: tool.name, description: tool.description,
      parameters: tool.input_schema as any,
      // Pi prepares ALL tool_call hooks before launching a parallel batch, so
      // a hook-only gate is insufficient. One sequential tool makes the entire
      // batch sequential, including built-in/result siblings.
      executionMode: "sequential",
      async execute(toolCallId, args, signal) {
        const active = signal ? AbortSignal.any([signal, shutdown.signal]) : shutdown.signal;
        if (gate) await barrier(gate, active);
        checkAbort(active);
        if (failedWait) throw new Error(failedBatch().reason);
        const credentialRequest = tool.name === "browser_login" && object(args) && args.action === "request_credential";
        const operatorRequest = tool.name === "ask_operator";
        let text: string;
        try {
          const response = await fetch(`${base}/tools`, {
            method: "POST", redirect: "error",
            headers: {Authorization: `Bearer ${token}`, "Content-Type": "application/json"},
            body: JSON.stringify({attempt, tool_call_id: normalizeCallId(toolCallId), tool_name: tool.name, arguments: args}),
            signal: AbortSignal.any([active, AbortSignal.timeout(30000)]),
          });
          checkAbort(active);
          if (!response.ok) {
            const rejection = await toolRejection(response, tool.name);
            checkAbort(active);
            throw rejection;
          }
          text = await response.text();
          checkAbort(active);
        } catch (error) {
          // A replay refresh may fail before any wait marker arrives. Do not
          // execute the rest of a login-dependent batch on that failure either.
          if (credentialRequest) {
            failedWait = true;
            throw new Error("Human login request failed before handoff");
          }
          throw error;
        }
        let payload: unknown;
        try { payload = JSON.parse(text); } catch { /* ordinary tools may return plain text */ }
        if (credentialRequest && object(payload) && payload.pending === false
            && payload.reason === "operator_no_account"
            && ((payload.status === "unavailable" && payload.retry_requires_operator === true)
              || (payload.status === "cancelled" && payload.run_id === runId && payload.attempt === attempt))) {
          failedWait = true;
          throw new Error(NO_ACCOUNT_NOTE);
        }
        if (credentialRequest && object(payload) && payload.status === "challenge_pending" && payload.pending === false) {
          failedWait = true;
          return {content:[{type:"text" as const,text:"This project account already has a pending verification request. Wait for the operator; do not send another code or register again."}],details:{server:"agent_dispatcher_live",tool:tool.name}};
        }
        if (operatorRequest && !(object(payload) && Object.hasOwn(payload, "_dispatcher_wait"))) {
          if (!object(payload) || !runId || payload.run_id !== runId || payload.attempt !== attempt
              || typeof payload.request_id !== "string" || !ID.test(payload.request_id)
              || typeof payload.expires_at !== "number" || !Number.isFinite(payload.expires_at)
              || payload.status !== "answered" || payload.pending !== false) {
            failedWait = true;
            throw new Error("Operator question did not return a valid answer");
          }
          text = handoffResult(
            payload as HumanWait,
            payload.status,
            typeof payload.answer === "string" ? payload.answer : "",
          );
        }
        if (credentialRequest && !(object(payload) && Object.hasOwn(payload, "_dispatcher_wait"))) {
          // A terminal replay has no marker. Only the scoped, explicit handoff
          // protocol is success; never reinterpret cancelled/expired or a
          // marker-less pending/legacy response as a completed login.
          if (!object(payload) || !runId || payload.run_id !== runId || payload.attempt !== attempt
              || typeof payload.request_id !== "string" || !ID.test(payload.request_id)
              || typeof payload.expires_at !== "number" || !Number.isFinite(payload.expires_at)
              || (payload.status !== "handed_back" && payload.status !== "submitted") || payload.pending !== false) {
            failedWait = true;
            throw new Error("Human login request did not return a valid handoff");
          }
          text = handoffResult(payload as HumanWait, payload.status);
        }
        if (object(payload) && Object.hasOwn(payload, "_dispatcher_wait")) {
          let wait: HumanWait;
          try {
            wait = marker(payload._dispatcher_wait, runId, attempt);
            if (payload.pending !== true) throw new Error("Invalid human login pending response");
          } catch (error) {
            failedWait = true;
            throw error;
          }
          let release!: () => void;
          gate = new Promise<void>(resolve => { release = resolve; });
          let resume: (() => void) | undefined;
          let stopHeartbeat: ((resumed: boolean) => void) | undefined;
          let handedBack = false;
          try {
            resume = budget?.pauseForHumanLogin();
            stopHeartbeat = heartbeat(wait);
            // The SAME execute promise remains outstanding: no tool result,
            // turn_end, or subsequent model request until the human hands back.
            text = await waitForHuman(wait, base, token, active);
            checkAbort(active);
            handedBack = true;
          } catch (error) {
            failedWait = true;
            throw error;
          } finally {
            gate = undefined;
            release();
            try { stopHeartbeat?.(handedBack); } finally { resume?.(); }
          }
        }
        if (boundary?.shouldWrapLiveTool(tool.name)) {
          text = boundary.wrap(tool.name, text);
        }
        return {content: [{type: "text" as const, text}], details: {server: "agent_dispatcher_live", tool: tool.name}};
      },
    });
  }
}

function barrier(gate: Promise<void>, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(cancelled()); return; }
    const abort = () => reject(cancelled());
    signal.addEventListener("abort", abort, {once: true});
    gate.then(() => {
      signal.removeEventListener("abort", abort);
      if (signal.aborted) reject(cancelled()); else resolve();
    });
  });
}
