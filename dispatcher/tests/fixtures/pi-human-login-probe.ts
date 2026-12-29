// Offline production-module probe: deterministic clock/fetch, no Pi/npm needed.
import assert from "node:assert/strict";
import {performance} from "node:perf_hooks";
import {readFileSync} from "node:fs";
const {installLiveTools} = await import(process.env.LIVE_MODULE!);
const {installBudget} = await import(process.env.BUDGET_MODULE!);
let now = 0;
const epoch = 1_800_000_000_000;
Date.now = () => epoch + now;
Object.defineProperty(performance, "now", {value: () => now});
const timers = new Set<any>();
globalThis.setTimeout = ((fn: () => void, delay: number) => {
  const timer = {fn, due: now + delay, unref() {}};
  timers.add(timer);
  return timer;
}) as any;
globalThis.clearTimeout = ((timer: any) => { timers.delete(timer); }) as any;
const timeouts: number[] = [];
AbortSignal.timeout = (ms: number) => {
  timeouts.push(ms);
  const controller = new AbortController();
  setTimeout(() => controller.abort(), ms);
  return controller.signal;
};
const flush = async () => { for (let n = 0; n < 40; n++) await Promise.resolve(); };
const advance = async (ms: number) => {
  const until = now + ms;
  for (;;) {
    const next = [...timers].filter(t => t.due <= until).sort((a, b) => a.due - b.due)[0];
    if (!next) break;
    now = next.due;
    timers.delete(next);
    next.fn();
    await flush();
  }
  now = until;
  await flush();
};
function fakePi() {
  const hooks: Record<string, any[]> = {};
  const tools: Record<string, any> = {};
  return {hooks, tools, on(name: string, handler: any) {(hooks[name] ??= []).push(handler);},
    registerTool(tool: any) {tools[tool.name] = tool;},
    async emit(name: string, event = {}, ctx: any = {}) {
      const results = [];
      for (const hook of hooks[name] ?? []) results.push(await hook(event, ctx));
      return results;
    }};
}
const run = "run-1", attempt = 1;
process.env.AGENT_DISPATCHER_LIVE_TOOLS = JSON.stringify([{name: "login", description: "login", input_schema: {type: "object"}}]);
process.env.AGENT_DISPATCHER_WORKER_BASE_URL = "http://localhost/worker/";
process.env.AGENT_DISPATCHER_WORKER_TOKEN = "worker-secret";
process.env.AGENT_DISPATCHER_RUN_ID = run;
process.env.AGENT_DISPATCHER_ATTEMPT = String(attempt);
const wait: any = {kind: "human_login", request_id: "lreq-test", run_id: run, attempt,
  expires_at: (epoch + 120000) / 1000, poll_after_seconds: 2};
const pending = () => ({pending: true, sensitive: "DO-NOT-FORWARD", _dispatcher_wait: wait});
const state = (status = "pending") => ({request_id: wait.request_id, run_id: run, attempt,
  status, pending: status === "pending" || status === "submitting", expires_at: wait.expires_at, secret: "DO-NOT-FORWARD"});
const requests: any[] = [];
let answer: () => any = () => state();
let initial: () => any = pending;
globalThis.fetch = (async (url: string, options: any) => {
  assert.equal(options.headers.Authorization, "Bearer worker-secret");
  assert.equal(options.redirect, "error");
  requests.push({url, options});
  if (options.method === "POST") return new Response(JSON.stringify(initial()));
  assert.equal(url, `http://localhost/worker/tool-waits/${encodeURIComponent(wait.request_id)}?attempt=1`);
  return answer();
}) as any;
const response = (body: any, status = 200) => new Response(JSON.stringify(body), {status});
const pi = fakePi();
const controller = new AbortController();
let aborted = 0;
const ctx = {signal: controller.signal, abort() {aborted++; controller.abort();}};
const budget = installBudget(pi, () => false);
await pi.emit("before_agent_start", {}, ctx);
installLiveTools(pi, budget);
assert.equal(pi.tools.login.executionMode, "sequential");
let settled = 0, result: any, error: any;
const execute = () => pi.tools.login.execute("call|nested", {}, controller.signal).then(
  (value: any) => {settled++; result = value;}, (err: any) => {settled++; error = err;});
const usage = () => JSON.parse(readFileSync(process.env.AGENT_DISPATCHER_BUDGET_PATH!, "utf8")).usage;
const mode = process.argv[2];

if (mode.startsWith("initial:")) {
  const cause = mode.split(":")[1];
  process.env.AGENT_DISPATCHER_LIVE_TOOLS = JSON.stringify([{name: "browser_login", description: "login", input_schema: {type: "object"}}]);
  const credentialPi = fakePi(); installLiveTools(credentialPi);
  globalThis.fetch = (async () => {
    if (cause === "transport") throw new Error("DO-NOT-FORWARD");
    if (cause === "body") return {ok: true, text: async () => {throw new Error("DO-NOT-FORWARD");}};
    if (cause === "http") return response({secret: "DO-NOT-FORWARD"}, 409);
    if (cause === "json") return new Response("bad DO-NOT-FORWARD");
    if (cause === "legacy") return response({handed_back: true});
    if (cause === "no_account") return response({...state("cancelled"), reason: "operator_no_account"});
    if (cause === "unavailable") return response({status: "unavailable", pending: false,
      reason: "operator_no_account", retry_requires_operator: true, handed_back: false});
    const current = state(["success", "run", "attempt"].includes(cause) ? "handed_back" : cause);
    if (cause === "run") current.run_id = "wrong-run";
    if (cause === "attempt") current.attempt = 2;
    return response(current);
  }) as any;
  let value: any, failure: any;
  try { value = await credentialPi.tools.browser_login.execute("request", {action: "request_credential"}, controller.signal); }
  catch (err) { failure = err; }
  const later = await credentialPi.emit("tool_call", {toolName: "bash"}, ctx);
  if (cause === "success") {
    assert.ok(!failure); assert.match(value.content[0].text, /Continue verify/);
    assert.ok(!value.content[0].text.includes("DO-NOT-FORWARD"));
    assert.equal(later[0], undefined);
  } else {
    assert.ok(failure); assert.equal(later[0].block, true);
    assert.ok(!failure.message.includes("DO-NOT-FORWARD"));
    if (["no_account", "unavailable"].includes(cause)) {
      assert.match(failure.message, /operator_no_account/);
      assert.match(failure.message, /continue anonymous testing/);
    }
  }
  await credentialPi.emit("turn_start");
  assert.equal((await credentialPi.emit("tool_call", {toolName: "safe_result"}, ctx))[0], undefined);
} else if (mode === "budget_overlap") {
  await advance(1000);
  const approval = budget.pauseForApproval();
  await advance(1000);
  const human = budget.pauseForHumanLogin();
  const human2 = budget.pauseForHumanLogin();
  await advance(600000);
  approval(); approval();
  await advance(600000);
  human(); human();
  assert.equal(aborted, 0);
  assert.equal(usage().elapsed_seconds, 1);
  human2();
  assert.equal(usage().elapsed_seconds, 1);
  assert.equal(usage().turns_completed, 0);
  await advance(3999);
  assert.equal(aborted, 0);
  await advance(2);
  assert.equal(aborted, 1);
  assert.equal(usage().yield_reason, "time_budget");
} else if (mode.startsWith("marker:")) {
  const field = mode.split(":")[1];
  if (field === "kind") wait.kind = "other";
  if (field === "run") wait.run_id = "other-run";
  if (field === "attempt") wait.attempt = 2;
  if (field === "id") wait.request_id = "bad?token=secret";
  if (field === "deadline") wait.expires_at = (epoch + 1800001) / 1000;
  if (field === "expired") wait.expires_at = epoch / 1000;
  if (field === "poll") wait.poll_after_seconds = 0;
  if (field === "pending") initial = () => ({...pending(), pending: false});
  await execute();
  assert.ok(error);
  assert.equal(settled, 1);
  assert.equal(requests.length, 1);
  assert.equal(usage().elapsed_seconds, 0);
} else if (mode.startsWith("fail:")) {
  const cause = mode.split(":")[1];
  answer = () => {
    if (/^\d+$/.test(cause)) return response({secret: "DO-NOT-FORWARD"}, Number(cause));
    if (cause === "403_broken_body") return {ok: false, status: 403,
      body: {cancel: async () => {}}, text() {throw new Error("Must not read authorization error body");}};
    if (cause === "json") return new Response("invalid DO-NOT-FORWARD");
    const current = state("handed_back");
    if (["cancelled", "expired", "discarded", "unknown"].includes(cause)) current.status = cause;
    if (cause === "no_account") { current.status = "cancelled"; current.reason = "operator_no_account"; }
    if (cause === "run") current.run_id = "other-run";
    if (cause === "attempt") current.attempt = 2;
    if (cause === "id") current.request_id = "other-request";
    if (cause === "deadline") current.expires_at += 1;
    if (cause === "pending") current.pending = true;
    return response(current);
  };
  const done = execute(); await flush();
  assert.equal(settled, 0);
  await advance(2000); await done;
  assert.ok(error);
  assert.equal(settled, 1);
  assert.equal(requests.length, 2, "fail closed without retrying authorization/identity failures");
  assert.ok(!error.message.includes("DO-NOT-FORWARD"));
  if (cause === "no_account") {
    assert.match(error.message, /operator_no_account/);
    assert.match(error.message, /continue anonymous testing/);
  }
  const later = await pi.emit("tool_call", {toolName: "dangerous"}, ctx);
  assert.equal(later[0].block, true);
  const posts = requests.length;
  await assert.rejects(pi.tools.login.execute("stale", {}, controller.signal), /remaining tools in this batch/);
  assert.equal(requests.length, posts, "No direct execute bypass of failed batch latch");
  await pi.emit("turn_start");
  assert.equal((await pi.emit("tool_call", {toolName: "safe_result"}, ctx))[0], undefined);
} else if (mode.startsWith("cancel:")) {
  const cause = mode.split(":")[1];
  let fetchAborted = false;
  const hanging = () => new Promise((_resolve, reject) => {
    requests.at(-1).options.signal.addEventListener("abort", () => {fetchAborted = true; reject(new Error("aborted"));}, {once: true});
  });
  answer = cause === "body" ? () => ({ok: true, status: 200, text: hanging}) : hanging;
  const done = execute(); await flush();
  let gateResult: any;
  const gateDone = pi.emit("tool_call", {toolName: "dangerous"}, ctx).then(value => {gateResult = value;});
  if (cause === "fetch" || cause === "body") await advance(2000);
  if (cause === "shutdown") await pi.emit("session_shutdown");
  else if (cause === "budget") {budget("time_budget"); ctx.abort();}
  else controller.abort();
  await flush(); await done;
  assert.equal(settled, 1);
  assert.ok(error);
  if (cause === "fetch" || cause === "body") assert.equal(fetchAborted, true);
  await gateDone;
  assert.equal(gateResult[0].block, true);
  await advance(10000);
  assert.equal(settled, 1);
  if (cause === "shutdown") assert.equal(aborted, 0, "Shutdown must not rearm a budget timer");
} else if (["request_timeout", "body_timeout"].includes(mode)) {
  let polls = 0;
  const hanging = () => new Promise((_resolve, reject) => {
    requests.at(-1).options.signal.addEventListener("abort", () => reject(new Error("5s timeout")), {once: true});
  });
  answer = () => {
    if (++polls > 1) return response(state("handed_back"));
    return mode === "request_timeout" ? hanging() : {ok: true, status: 200, text: hanging};
  };
  const done = execute(); await flush();
  await advance(8999); assert.equal(settled, 0);
  await advance(1); await done;
  assert.equal(settled, 1); assert.ok(!error); assert.equal(polls, 2);
  assert.equal(timeouts[1], 5000);
} else if (["late_success", "clock_rewind"].includes(mode)) {
  wait.expires_at = (epoch + 6000) / 1000;
  answer = mode === "late_success"
    ? () => new Promise(resolve => setTimeout(() => resolve(response(state("handed_back"))), 5000))
    : () => response(state());
  const done = execute(); await flush();
  if (mode === "clock_rewind") Date.now = () => epoch + now - 3600000;
  await advance(7001); await done;
  assert.equal(settled, 1); assert.match(error.message, /expired/);
} else if (mode === "encoded_id") {
  wait.request_id = "lreq/a:b~";
  wait.poll_url = "http://untrusted.invalid/steal";
  answer = () => response({...state("handed_back"), poll_url: "http://untrusted.invalid/steal"});
  const done = execute(); await flush();
  await advance(2000); await done;
  assert.ok(!error); assert.equal(settled, 1);
  assert.ok(!result.content[0].text.includes("untrusted"));
} else if (mode === "timeout" || mode === "retry") {
  let polls = 0;
  wait.expires_at = (epoch + 7000) / 1000;
  answer = () => {
    polls++;
    if (polls === 1) throw new Error("transient");
    if (mode === "timeout" || polls === 2) return response({}, 503);
    return response(state("handed_back"));
  };
  const done = execute(); await flush();
  await advance(7001); await done;
  assert.equal(settled, 1);
  if (mode === "timeout") {assert.match(error.message, /expired/); assert.equal(polls, 3);}
  else {assert.ok(!error); assert.equal(polls, 3);}
  assert.ok(timeouts.slice(1).every(ms => ms <= 5000));
} else if (mode.startsWith("business_error")) {
  const status = mode.endsWith("422") ? 422 : 409;
  const detail = "observations.0.method: endpoint requires an HTTP method such as GET";
  globalThis.fetch = (async () => response(
    mode.endsWith("unstructured") ? {secret: "DO-NOT-FORWARD"}
      : {detail: JSON.stringify({detail: mode.endsWith("structured")
          ? {code: "invalid_arguments", message: detail} : detail})}, status)) as any;
  await execute();
  assert.equal(settled, 1);
  assert.match(error.message, new RegExp(`HTTP ${status}`));
  if (!mode.endsWith("unstructured")) {
    assert.ok(error.message.includes(detail), error.message);
  }
  assert.ok(!error.message.includes("DO-NOT-FORWARD"));
} else if (mode === "normal" || mode === "http_error") {
  initial = () => ({ordinary: "result"});
  if (mode === "http_error") globalThis.fetch = (async () => response({secret: "DO-NOT-FORWARD"}, 403)) as any;
  await execute();
  assert.equal(settled, 1);
  if (mode === "normal") assert.equal(JSON.parse(result.content[0].text).ordinary, "result");
  else {
    assert.match(error.message, /HTTP 403/); assert.ok(!error.message.includes("DO-NOT-FORWARD"));
    assert.equal((await pi.emit("tool_call", {toolName: "bash"}, ctx))[0], undefined, "Other tools retain their existing error semantics");
  }
} else {
  assert.ok(["handed_back", "submitted", "submitting", "heartbeat"].includes(mode));
  const finalStatus = mode === "submitted" ? "submitted" : "handed_back";
  await advance(1000);
  let humanDone = false;
  answer = () => response(state(humanDone ? finalStatus : mode === "submitting" ? "submitting" : "pending"));
  const done = execute(); await flush();
  assert.equal(settled, 0);
  let siblingStarted = false;
  const blocked = pi.emit("tool_call", {toolName: "dangerous"}, ctx).then(() => {siblingStarted = true;});
  await advance(mode === "heartbeat" ? 40000 : 10000); // exceeds execution AND idle budgets
  assert.equal(settled, 0);
  assert.equal(siblingStarted, false);
  assert.equal(aborted, 0);
  assert.equal(usage().turns_completed, 0);
  assert.equal(usage().elapsed_seconds, 1);
  // A distinct installation/Run is never held by this Run's gate.
  process.env.AGENT_DISPATCHER_RUN_ID = "run-2";
  const other = fakePi(); installLiveTools(other);
  initial = () => ({ordinary: "another run continues"});
  const otherResult = await other.tools.login.execute("other", {}, new AbortController().signal);
  assert.equal(JSON.parse(otherResult.content[0].text).ordinary, "another run continues");
  assert.equal(settled, 0);
  humanDone = true;
  await advance(2000); await done; await blocked;
  assert.equal(settled, 1); assert.ok(!error); assert.equal(siblingStarted, true);
  const output = JSON.parse(result.content[0].text);
  assert.equal(output.status, finalStatus); assert.equal(output.pending, false);
  assert.match(output.note, /Continue verify/);
  if (mode === "submitted") {
    assert.match(output.note, /Read profiles and open/);
    assert.ok(!output.note.includes("returned browser control"));
  }
  assert.ok(!result.content[0].text.includes("DO-NOT-FORWARD"));
  assert.ok(!result.content[0].text.includes("_dispatcher_wait"));
  await pi.emit("turn_end", {message: {stopReason: "toolUse"}}, ctx);
  assert.equal(usage().turns_completed, 1);
  assert.equal(usage().elapsed_seconds, 1);
  await advance(3999); assert.equal(aborted, 0);
  await advance(2); assert.equal(aborted, 1);
  assert.equal(settled, 1);
  assert.equal(usage().yield_reason, "time_budget");
}
await pi.emit("session_shutdown");
console.log(JSON.stringify({probe: mode, ok: true}));
