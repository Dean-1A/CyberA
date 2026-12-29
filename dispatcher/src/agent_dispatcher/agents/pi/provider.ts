import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { openAIResponsesApi, openAICompletionsApi, anthropicMessagesApi } from "@earendil-works/pi-ai";
import { modelErrorFetch } from "./model-errors.ts";
import { modelTransportFetch } from "./model-transport.ts";
import { readFileSync, writeSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { installBudget } from "./budget.ts";
import { installLiveTools } from "./live-tools.ts";
import { installControl } from "./control.ts";
import { installRuntimeCapabilities } from "./runtime-capabilities.ts";
import { installUntrustedBoundary } from "./untrusted-boundary.ts";

type JsonObject = Record<string, unknown>;
const WAIT_MS = 660_000;
const POLL_MS = 3_000;
const HTTP_TIMEOUT_MS = 30_000;
const NETWORK_TOOLS = new Set(["webfetch", "websearch", "web_fetch", "web_search", "fetch_content", "websearchprime"]);
const EGRESS = /(?<![\w-])(?:curl|wget|nc|ncat|netcat|telnet|ssh|scp|sftp|ftp|rsync)(?![\w-])/i;
// GLM Coding Plan 托管搜索。Bearer 在连接时由 Pi 从环境展开，密钥不落盘。
const WEB_SEARCH_URL = "https://open.bigmodel.cn/api/mcp/web_search_prime/mcp";

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Agent Dispatcher Pi provider: missing ${name}`);
  return value;
}

function positiveInteger(name: string, fallback: number): number {
  const value = Number.parseInt(process.env[name] ?? "", 10);
  return Number.isSafeInteger(value) && value > 0 ? value : fallback;
}

function modelFetchWithSession(baseFetch: typeof fetch, baseUrl: string): typeof fetch {
  if (!baseUrl.includes("/inference/go/")) return baseFetch;
  const sessionId = process.env.AGENT_DISPATCHER_RUN_ID?.trim();
  if (!sessionId) throw new Error("Agent Dispatcher Pi provider: missing AGENT_DISPATCHER_RUN_ID");
  return (input, init) => {
    const headers = new Headers(input instanceof Request ? input.headers : undefined);
    new Headers(init?.headers).forEach((value, key) => headers.set(key, value));
    headers.set("x-opencode-session", sessionId);
    return baseFetch(input, { ...init, headers });
  };
}

// Built-in MCP prefixes `mcp__<server>__`. Classify by the tool itself; the
// approval record keeps the full name, which shows the source server.
function approvalToolName(toolName: string): string {
  return (toolName.startsWith("mcp__") ? toolName.slice(toolName.lastIndexOf("__") + 2) : toolName).toLowerCase();
}

function approvalSubject(toolName: string, input: JsonObject): string | undefined {
  const normalized = approvalToolName(toolName);
  if (NETWORK_TOOLS.has(normalized)) {
    return `${toolName} ${String(input.url ?? input.query ?? input.search_query ?? "")}`.trim();
  }
  if (normalized !== "bash") return undefined;
  const command = typeof input.command === "string" ? input.command.trim() : "";
  return command || undefined;
}

// pi composes tool call ids as `call_<id>|fc_<hash>` when a session resumes
// across models; the pipe is outside the Dispatcher's Identifier charset and
// used to fail approval creation with a misleading 422 "unreachable".
function approvalCallId(value: string | number): string {
  const normalized = String(value).replace(/[^A-Za-z0-9._:/~-]/g, "_");
  return (/^[A-Za-z0-9]/.test(normalized) ? normalized : `pi_${normalized || Date.now()}`).slice(0, 256);
}

async function approvalCall(
  path: string,
  body?: JsonObject,
  signal?: AbortSignal,
): Promise<JsonObject | undefined> {
  const base = process.env.AGENT_DISPATCHER_APPROVAL_BASE_URL?.replace(/\/+$/, "");
  const token = process.env.AGENT_DISPATCHER_APPROVAL_TOKEN;
  if (!base || !token) return undefined;
  const timeout = AbortSignal.timeout(HTTP_TIMEOUT_MS);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  try {
    const response = await fetch(`${base}${path}`, {
      method: body ? "POST" : "GET",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
      signal: combined,
    });
    if (!response.ok) return undefined;
    return await response.json() as JsonObject;
  } catch {
    return undefined;
  }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => { clearTimeout(timer); resolve(); }, { once: true });
  });
}

export default function (pi: ExtensionAPI) {
  const api = required("PI_API");
  if (api !== "openai-responses" && api !== "openai-completions" && api !== "anthropic-messages") {
    throw new Error(`Agent Dispatcher Pi provider: unsupported PI_API ${api}`);
  }
  const model = required("PI_MODEL");
  const modelName = model.toLowerCase().replaceAll("_", ".");
  const glm = /(?:^|[-/])glm-(?:5(?:\.\d+)?|4\.[67])(?:$|-)/.test(modelName);
  const glmEffort = /(?:^|[-/])glm-5\.[23](?:$|-)/.test(modelName);
  const deepseek = /(?:^|[-/])deepseek-/.test(modelName);
  const qwen = /(?:^|[-/])qwen3\./.test(modelName);
  const kimiK3 = /(?:^|[-/])kimi-k3(?:$|-)/.test(modelName);
  const thinkingLevelMap = {
    off: "none", minimal: "minimal", low: "low", medium: "medium",
    high: "high", xhigh: "xhigh", max: "max",
  };
  // Gateway URLs conceal the original provider. Declare the wire format from
  // the upstream model ID so effort and thinking toggles keep their semantics.
  const compat = api === "openai-completions"
    ? glm ? { supportsDeveloperRole: false, thinkingFormat: "zai" as const,
        supportsReasoningEffort: glmEffort, maxTokensField: "max_tokens" as const }
      : deepseek ? { supportsDeveloperRole: false, thinkingFormat: "deepseek" as const,
        supportsReasoningEffort: true, maxTokensField: "max_tokens" as const }
      : qwen ? { supportsDeveloperRole: false, thinkingFormat: "qwen" as const,
        supportsReasoningEffort: false, maxTokensField: "max_tokens" as const }
      : kimiK3 ? { supportsDeveloperRole: false, supportsReasoningEffort: true }
      : undefined
    : undefined;
  const native = api === "openai-responses" ? openAIResponsesApi()
    : api === "openai-completions" ? openAICompletionsApi() : anthropicMessagesApi();
  const baseUrl = required("PI_BASE_URL").replace(/\/+$/, "");
  pi.registerProvider("agent-dispatcher", {
    name: "Agent Dispatcher",
    // The Anthropic SDK appends /v1/messages; accept the same root or /v1
    // gateway URL as the healthcheck instead of requesting /v1/v1/messages.
    baseUrl: api === "anthropic-messages" ? baseUrl.replace(/\/v1$/, "") : baseUrl,
    apiKey: "$PI_API_KEY",
    authHeader: true,
    api,
    streamSimple: (model, context, options) => native.streamSimple(model, context, {
      ...options,
      fetch: modelErrorFetch(modelFetchWithSession(
        modelTransportFetch(options?.fetch ?? globalThis.fetch), baseUrl,
      )),
    }),
    models: [{
      id: model,
      name: model,
      reasoning: process.env.PI_REASONING !== "false",
      // Pi otherwise clamps xhigh/max to high for custom model registrations.
      thinkingLevelMap,
      input: ["text"],
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow: positiveInteger("PI_CONTEXT_WINDOW", 200000),
      maxTokens: positiveInteger("PI_MAX_TOKENS", 32768),
      ...(compat ? { compat } : {}),
    }],
  });

  // Session-only servers: they connect with the agent dir's mcp.json servers
  // (an image's own MCP), which the Run cannot overwrite or merge into.
  const mcpConfig = process.env.AGENT_DISPATCHER_MCP_CONFIG;
  if (mcpConfig) {
    const servers = JSON.parse(readFileSync(mcpConfig, "utf8")).mcpServers as Record<string, JsonObject>;
    for (const [name, server] of Object.entries(servers)) pi.registerMcpServer(name, server as any);
  }
  if (process.env.PI_WEB_SEARCH_TOKEN?.trim()) {
    // 空值表示部署未配置托管搜索：视为关闭而不是错误。
    pi.registerMcpServer("glm_web_search", {
      url: WEB_SEARCH_URL,
      headers: { Authorization: "Bearer ${PI_WEB_SEARCH_TOKEN}" },
      exposure: "direct",
    } as any);
  }
  const resultServer = "agent_dispatcher";
  const resultTools: string[] = JSON.parse(process.env.AGENT_DISPATCHER_PI_RESULT_TOOLS || "[]");

  let stoppingAfterResult = false;
  let repeatedToolError = { key: "", tool: "", count: 0, steered: false };
  const errorSignature = (result: any) => {
    const text = Array.isArray(result?.content)
      ? result.content.find((block: any) => block?.type === "text")?.text ?? ""
      : "";
    return String(text).split(/\r?\n/, 1)[0].trim().slice(0, 120);
  };
  pi.on("before_agent_start", (event: any) => {
    stoppingAfterResult = false;
    repeatedToolError = { key: "", tool: "", count: 0, steered: false };
    if (resultTools.length && event?.systemPromptOptions?.sections) {
      event.systemPromptOptions.sections.result_tools =
        `Result submission tool(s) in this session: ${resultTools.join(", ")}. `
        + "Always invoke the exact declared tool name including its mcp__ prefix (never omit the prefix).";
    }
  });
  pi.on("message_end", (event, ctx) => {
    const message = event.message;
    // Pi 可能在下一轮准备阶段将主动取消标成 error；仅纠正本扩展发起的取消。
    if (stoppingAfterResult && ctx.signal?.aborted && message.role === "assistant"
        && message.stopReason === "error" && message.errorMessage === "This operation was aborted") {
      return { message: { ...message, stopReason: "aborted" as const } };
    }
  });
  pi.on("turn_end", (event, ctx) => {
    const runId = process.env.AGENT_DISPATCHER_RUN_ID;
    const resultPath = process.env.AGENT_DISPATCHER_RESULT_PATH;
    if (!runId || !resultPath || ctx.signal?.aborted) return;
    for (const result of event.toolResults) {
      const details = result.details as JsonObject | undefined;
      if (result.isError || details?.server !== resultServer) continue;
      const call = event.message.content.find(
        (block) => block.type === "toolCall" && block.id === result.toolCallId,
      );
      if (call?.type !== "toolCall") continue;
      for (const block of result.content) {
        if (block.type !== "text") continue;
        try {
          const ack = JSON.parse(block.text);
          if (ack?.accepted !== true || ack.run_id !== runId) continue;
          const recorded = JSON.parse(readFileSync(resultPath, "utf8"));
          if (recorded?.tool_name !== details.tool || !isDeepStrictEqual(recorded.arguments, call.arguments)) continue;
          // turn_end 时本轮所有工具结果均已写入会话；只结束执行，不杀进程，保留续跑上下文。
          stoppingAfterResult = true;
          ctx.abort();
          return;
        } catch {
          // 缺失、损坏或不匹配的结果不能触发提前结束，保留正常修复和重试流程。
        }
      }
    }
  });

  // Keep budget turn_end after the accepted-result handler, then share its
  // pause accounting with live tools without replacing the active Pi session.
  const requestYield = installBudget(pi, () => stoppingAfterResult);
  // Circuit breaker for repeated identical tool errors (e.g. output-token-limit
  // truncation bursts or locked browser-lease retry loops).
  pi.on("turn_end", (event, ctx) => {
    if (stoppingAfterResult || ctx.signal?.aborted || !event.toolResults.length) return;
    for (const result of event.toolResults) {
      if (!result.isError) {
        repeatedToolError = { key: "", tool: "", count: 0, steered: false };
        continue;
      }
      const tool = String(result.toolName || "unknown");
      const key = `${tool}::${errorSignature(result)}`;
      if (key === repeatedToolError.key) {
        repeatedToolError.count += 1;
      } else {
        repeatedToolError = { key, tool, count: 1, steered: false };
      }
    }
    if (repeatedToolError.count >= 20 || (repeatedToolError.steered && repeatedToolError.count >= 8)) {
      writeSync(2, `Agent Dispatcher Pi provider: circuit breaker tripped on ${repeatedToolError.tool} (${repeatedToolError.count} consecutive identical errors)\n`);
      requestYield?.("max_turns");
      ctx.abort();
      return;
    }
    if (repeatedToolError.count >= 5 && !repeatedToolError.steered) {
      repeatedToolError.steered = true;
      pi.sendUserMessage(
        `工具 ${repeatedToolError.tool} 已连续失败 ${repeatedToolError.count} 次且报错相同。请立即停止重复该调用：核对报错中的精确工具名/参数或租约状态；若本租约已锁定或无法修复，请立刻调用 save_checkpoint 或对应的终态结果工具收口。`,
        { deliverAs: "steer" },
      );
    }
  });
  installRuntimeCapabilities(pi);
  const boundary = installUntrustedBoundary(pi);
  installLiveTools(pi, requestYield, boundary);
  installControl(pi, () => stoppingAfterResult, requestYield);
  pi.on("turn_start", (_event, ctx) => {
    // MCP servers connect in the background; Pi waits for direct ones before
    // the first request. A Run whose result tools never arrived cannot finish,
    // so stop before any model request instead of spending its budget.
    const active = new Set(pi.getActiveTools());
    const missing = resultTools.filter(name => !active.has(name));
    if (!missing.length) return;
    pi.setActiveTools([]);
    writeSync(2, `Agent Dispatcher Pi provider: missing required result tools: ${missing.join(", ")}\n`);
    ctx.abort();
  });

  pi.on("tool_call", async (event, ctx) => {
    if (!process.env.AGENT_DISPATCHER_APPROVAL_TOKEN) return undefined;
    const input = event.input && typeof event.input === "object" ? event.input as JsonObject : {};
    const command = approvalSubject(event.toolName, input);
    if (!command) return undefined;
    const normalized = approvalToolName(event.toolName);
    const known = NETWORK_TOOLS.has(normalized) || (normalized === "bash" && EGRESS.test(command));
    // Approval is triggered by possible data mutation, not by egress alone:
    // read-only verification passes; unknown or mutating commands ask the human.
    const classified = await approvalCall("/classify", { tool: event.toolName, command }, ctx.signal);
    if (classified?.requires_approval === false) return undefined;
    let auditReason = "模型审计不可用，按疑似外发处理。";
    if (typeof classified?.reason === "string" && classified.reason) {
      auditReason = classified.reason.slice(0, 1024);
    } else if (known) {
      auditReason = "确定性规则识别到显式外连工具，等待人工确认读写性质。";
    }
    let request = await approvalCall("", {
      tool: event.toolName,
      command,
      tool_call_id: approvalCallId(event.toolCallId ?? `pi-${Date.now()}`),
      rationale: typeof input.description === "string" ? input.description.slice(0, 4096) : "",
      audit_reason: auditReason,
    }, ctx.signal);
    if (!request || typeof request.id !== "string") {
      return { block: true, reason: "Outbound approval is required but Dispatcher is unreachable." };
    }
    const resumeBudget = request.status === "pending" ? requestYield?.pauseForApproval() : undefined;
    try {
      const deadline = Date.now() + WAIT_MS;
      while (request.status === "pending" && Date.now() < deadline && !ctx.signal?.aborted) {
        await sleep(POLL_MS, ctx.signal);
        const current = await approvalCall(`/${encodeURIComponent(request.id)}`, undefined, ctx.signal);
        if (current) request = current;
      }
      const note = typeof request.note === "string" && request.note ? `: ${request.note}` : "";
      if (request.status === "approved") {
        const consumed = await approvalCall(`/${encodeURIComponent(String(request.id))}/consume`, {}, ctx.signal);
        if (consumed?.status === "consumed") return undefined;
        return { block: true, reason: "Approval could not be consumed." };
      }
      if (request.status === "denied") {
        return { block: true, reason: `A human denied this operation${note}.` };
      }
      return { block: true, reason: "Approval expired or was cancelled." };
    } finally {
      resumeBudget?.();
    }
  });
}
