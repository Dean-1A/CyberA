import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { writeSync } from "node:fs";
import type { YieldReason } from "./budget.ts";

export function installControl(
  pi: ExtensionAPI,
  resultAccepted: () => boolean,
  requestYield: ((reason: YieldReason) => boolean) | undefined,
) {
  const base = process.env.AGENT_DISPATCHER_WORKER_BASE_URL;
  const token = process.env.AGENT_DISPATCHER_WORKER_TOKEN;
  const attempt = Number(process.env.AGENT_DISPATCHER_ATTEMPT);
  if (!base || !token || !attempt) return;
  let appliedId: string | undefined;
  pi.on("turn_end", async (_event, ctx) => {
    if (resultAccepted() || ctx.signal?.aborted) return;
    const response = await fetch(`${base}/control?attempt=${attempt}`, {
      headers: {Authorization: `Bearer ${token}`},
      signal: AbortSignal.timeout(5000),
    }).catch(() => null);
    if (!response?.ok) return;
    const body = await response.json().catch(() => ({}));
    // A budget may expire while the HTTP request is in flight.
    if (resultAccepted() || ctx.signal?.aborted) return;
    if (typeof body.id !== "string" || body.attempt !== attempt
        || !["steer", "stop", "checkpoint"].includes(body.kind)) return;
    if (appliedId !== body.id) {
      let prompt: string | undefined;
      if (body.kind === "steer") {
        if (typeof body.message !== "string") return;
        prompt = `规划器实时指引（请结合当前进展调整策略或及时止损）：${body.message}`;
        pi.sendUserMessage(prompt, {deliverAs: "steer"});
      } else {
        if (!requestYield?.(body.kind === "stop" ? "planner_stop" : "planner_checkpoint")) return;
        ctx.abort();
      }
      appliedId = body.id;
      writeSync(1, JSON.stringify({
        type: "dispatcher_control", kind: body.kind, state: "applied",
        control_id: body.id, message: body.message, prompt,
      }) + "\n");
    }
    // GET is non-destructive. If this acknowledgement fails, the same command
    // is returned next turn and acknowledged without injecting it twice.
    await fetch(`${base}/control/ack`, {
      method: "POST",
      headers: {Authorization: `Bearer ${token}`, "Content-Type": "application/json"},
      body: JSON.stringify({attempt, control_id: body.id}),
      signal: AbortSignal.timeout(2000),
    }).catch(() => null);
  });
}
