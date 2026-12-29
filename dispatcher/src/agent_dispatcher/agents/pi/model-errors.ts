// Wrap only the model adapter's fetch, never global fetch or tool traffic.
import { createHash, randomUUID } from "node:crypto";
import { writeSync } from "node:fs";
import { isIP } from "node:net";

const MAX_BODY = 65536;
const REQUEST_HEADERS = ["x-request-id", "request-id", "x-ms-request-id", "x-bce-request-id", "traceparent"];
const FINISH_REASONS = new Set(["stop", "length", "tool_calls", "function_call", "content_filter", "end_turn", "tool_use", "max_tokens", "stop_sequence", "refusal", "pause_turn", "max_output_tokens"]);
const FILTER_CATEGORIES = ["hate", "sexual", "violence", "self_harm", "jailbreak", "protected_material_text", "protected_material_code"];

function emit(record: object) {
  // Same bounded NDJSON channel as budget.ts; Pi guards console/stdout.
  writeSync(1, JSON.stringify(record) + "\n");
}
function redact(value: string): string {
  for (const [name, secret] of Object.entries(process.env)) {
    if (!secret) continue;
    const secrets = /_(KEY|TOKEN|SECRET)$/i.test(name) ? [secret] : [];
    if (/^(?:HTTP|HTTPS|ALL)_PROXY$/i.test(name)) {
      try {
        const proxy = new URL(secret);
        for (const part of [proxy.username, proxy.password]) {
          if (part) {
            secrets.push(part);
            try { secrets.push(decodeURIComponent(part)); } catch { /* Keep the encoded form. */ }
          }
        }
      } catch { /* An invalid proxy URL belongs to the transport, not diagnostics. */ }
    }
    for (const item of secrets) for (const form of [item, JSON.stringify(item).slice(1, -1), encodeURIComponent(item)]) {
      value = value.split(form).join("[REDACTED]");
    }
  }
  return value.replace(/\b(https?:\/\/)[^\s/?#]*@/gi, "$1[REDACTED]@")
    .replace(/\b(Bearer|Basic)\s+[^\s"<>]+/gi, "$1 [REDACTED]");
}

// Never serialize Error objects, their arbitrary messages/stacks, or request headers.
function transportError(error: unknown, depth = 0, budget = {left: 8}): Record<string, unknown> {
  const safe: Record<string, unknown> = {error_type: "Error"};
  if (!error || typeof error !== "object" || depth > 3 || budget.left-- <= 0) return safe;
  try {
    const value = error as Record<string, any>;
    if (["Error", "TypeError", "AbortError", "TimeoutError", "SocketError", "AggregateError",
      "RequestAbortedError", "HeadersTimeoutError", "BodyTimeoutError", "ConnectTimeoutError",
      "ResponseContentLengthMismatchError", "DOMException"].includes(value.name)) safe.error_type = value.name;
    if (typeof value.code === "string" && value.code.length <= 80 && /^(?:UND_ERR_[A-Z_]+|ERR_[A-Z_]+|E[A-Z0-9_]{1,32}|ABORT_ERR)$/.test(value.code)) {
      safe.transport_code = redact(value.code);
    } else if (Number.isSafeInteger(value.code) && value.code >= 0 && value.code <= 65535) safe.transport_code = value.code;
    if (value.socket && typeof value.socket === "object") {
      const socket: Record<string, unknown> = {};
      for (const key of ["localAddress", "remoteAddress"]) {
        const address = value.socket[key];
        if (typeof address === "string" && address.length <= 64 && isIP(address.split("%", 1)[0])) socket[key] = address.split("%", 1)[0];
      }
      for (const key of ["localPort", "remotePort", "bytesRead", "bytesWritten"]) {
        const item = value.socket[key];
        if (Number.isSafeInteger(item) && item >= 0 && (!key.endsWith("Port") || item <= 65535)) socket[key] = item;
      }
      if (Object.keys(socket).length) safe.socket = socket;
    }
    // A fixed library-generated template yields only a status number, never text.
    if (typeof value.message === "string") {
      const match = /^Proxy response \(([1-5]\d\d)\) !== 200 when HTTP Tunneling$/.exec(value.message);
      if (match) safe.proxy_http_status = Number(match[1]);
    }
    if (value.cause && depth < 3) {
      const cause = transportError(value.cause, depth + 1, budget);
      safe.cause = cause;
      if (cause.proxy_http_status) safe.proxy_http_status = cause.proxy_http_status;
    }
    if (Array.isArray(value.errors) && depth < 3) safe.errors = value.errors.slice(0, 3).map(item => transportError(item, depth + 1, budget));
  } catch { /* Error getters must not interfere with the original exception. */ }
  return safe;
}
function identifier(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > 256 || !/^[A-Za-z0-9._:/-]+$/.test(value)) return;
  return redact(value);
}
function requestSummary(input: RequestInfo | URL, init?: RequestInit) {
  const summary: Record<string, unknown> = {model: identifier(process.env.PI_MODEL),
    transport_policy: process.env.PI_MODEL_PROXY_POLICY === "direct" ? "direct" : "inherit"};
  try {
    const url = new URL(input instanceof Request ? input.url : String(input));
    // No userinfo, query, request headers, prompts, source or tool arguments.
    summary.endpoint = redact(url.origin + url.pathname).slice(0, 512);
  } catch { /* Fetch reports invalid URLs itself. */ }
  if (typeof init?.body === "string") {
    summary.request_bytes = Buffer.byteLength(init.body);
    summary.request_sha256 = createHash("sha256").update(init.body).digest("hex");
    try {
      const body = JSON.parse(init.body);
      if (Array.isArray(body.messages)) summary.message_count = body.messages.length;
      if (Array.isArray(body.input)) summary.input_item_count = body.input.length;
      if (Array.isArray(body.tools)) summary.tool_count = body.tools.length;
    } catch { /* Non-JSON request bodies are not recorded. */ }
  }
  return summary;
}

/** Observe only protocol metadata while forwarding the original bytes unchanged. */
function observeResponse(response: Response, log: (stage: string, value?: object) => void,
  started: number, headersAt: number, signal?: AbortSignal | null): Response {
  if (!response.body) { log("complete", {response_bytes: 0, response_chunks: 0, protocol_done: false}); return response; }
  const sse = response.headers.get("Content-Type")?.includes("text/event-stream");
  const decoder = new TextDecoder();
  let pending = "", eventData = "", skipLine = false, skipEvent = false;
  let bytes = 0, chunks = 0, events = 0, parseErrors = 0, truncated = false, protocolDone = false;
  let firstChunkAt: number | undefined, lastChunkAt: number | undefined;
  let eventIsError = false;
  const reasons = new Set<string>();
  const metadata: Record<string, unknown> = {};
  const filters: Record<string, object> = {};
  let lastMetadata = "";
  function snapshot() {
    const now = performance.now();
    return {response_bytes: bytes, response_chunks: chunks, protocol_events: events,
      ttfb_ms: Math.round(headersAt - started), body_elapsed_ms: Math.round(now - headersAt),
      first_body_elapsed_ms: firstChunkAt === undefined ? undefined : Math.round(firstChunkAt - started),
      last_chunk_elapsed_ms: lastChunkAt === undefined ? undefined : Math.round(lastChunkAt - started),
      idle_ms: Math.round(now - (lastChunkAt ?? headersAt)), protocol_done: protocolDone,
      finish_reasons: [...reasons], ...metadata,
      ...(Object.keys(filters).length ? {filter_results: filters} : {}),
      diagnostic_parse_errors: parseErrors, diagnostic_truncated: truncated};
  }
  function emitMetadata() {
    if (!(reasons.size || protocolDone || Object.keys(filters).length || metadata.upstream_code
      || metadata.sse_error || metadata.refusal_present || metadata.provider_status)) return;
    const signature = JSON.stringify({finish_reasons: [...reasons], protocol_done: protocolDone, ...metadata, filters});
    if (signature === lastMetadata) return;
    lastMetadata = signature;
    // Before forwarding: an SDK may throw on an SSE error or cancel after DONE.
    log("provider_event", snapshot());
  }
  function filter(source: string, value: any) {
    if (!value || typeof value !== "object") return;
    const safe: Record<string, object> = {};
    for (const category of FILTER_CATEGORIES) {
      const item = value[category];
      if (!item || typeof item !== "object") continue;
      const flags: Record<string, unknown> = {};
      for (const key of ["filtered", "detected"]) if (typeof item[key] === "boolean") flags[key] = item[key];
      if (["safe", "low", "medium", "high"].includes(item.severity)) flags.severity = item.severity;
      if (Object.keys(flags).length) safe[category] = flags;
    }
    if (Object.keys(safe).length) filters[source] = {...filters[source], ...safe};
  }
  function inspect(text: string) {
    if (eventIsError) metadata.sse_error = true;
    if (text.trim() === "[DONE]") { protocolDone = true; emitMetadata(); return; }
    if (!text.trim()) { emitMetadata(); return; }
    try {
      const data = JSON.parse(text);
      if (!data || typeof data !== "object") return;
      events++;
      const responseData = data.response ?? data;
      if (["message_stop", "response.completed", "response.incomplete", "response.failed"].includes(data.type)) protocolDone = true;
      if (data.error || data.type === "error" || data.type === "response.failed" || responseData.status === "failed") metadata.sse_error = Boolean(sse);
      const id = identifier(responseData.id ?? data.message?.id);
      if (id) metadata.response_id = id;
      const upstreamId = identifier(responseData.request_id);
      if (upstreamId) metadata.upstream_body_request_id = upstreamId;
      const reason = responseData.incomplete_details?.reason ?? data.delta?.stop_reason ?? data.message?.stop_reason;
      if (FINISH_REASONS.has(reason)) reasons.add(reason);
      if (["completed", "incomplete", "failed"].includes(responseData.status)) metadata.provider_status = responseData.status;
      const rawCode = responseData.error?.code ?? responseData.error?.type ?? data.error_code;
      const code = identifier(typeof rawCode === "number" && Number.isSafeInteger(rawCode) ? String(rawCode) : rawCode);
      if (code) metadata.upstream_code = code;
      if (["response.refusal.delta", "response.refusal.done"].includes(data.type)) metadata.refusal_present = true;
      for (const choice of Array.isArray(data.choices) ? data.choices.slice(0, 8) : []) {
        if (FINISH_REASONS.has(choice?.finish_reason)) reasons.add(choice.finish_reason);
        if (choice?.delta?.refusal || choice?.message?.refusal) metadata.refusal_present = true;
        filter("completion", choice?.content_filter_results);
      }
      for (const item of Array.isArray(data.prompt_filter_results) ? data.prompt_filter_results.slice(0, 8) : []) {
        filter("prompt", item?.content_filter_results);
      }
      emitMetadata();
    } catch { parseErrors++; emitMetadata(); }
  }
  function line(value: string) {
    if (skipLine) { skipLine = false; skipEvent = true; return; }
    value = value.replace(/\r$/, "");
    if (!value) {
      if (!skipEvent) inspect(eventData);
      else if (eventIsError) { metadata.sse_error = true; emitMetadata(); }
      eventData = ""; skipEvent = false; eventIsError = false;
    } else if (value.startsWith("event:")) {
      eventIsError = value.slice(6).trim() === "error";
    } else if (value.startsWith("data:") && !skipEvent) {
      eventData += value.slice(5).trimStart() + "\n";
      if (eventData.length > MAX_BODY) { eventData = ""; skipEvent = true; truncated = true; }
    }
  }
  const reader = response.body.getReader();
  let cancelled = false, sourceEnded = false;
  function release() { try { reader.releaseLock(); } catch { /* An outstanding read owns the lock until it settles. */ } }
  // HWM 0 adds no prefetch. Keep the existing parser TransformStream/backpressure.
  const guarded = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const part = await reader.read();
        if (cancelled) return;
        if (part.done) { sourceEnded = true; release(); controller.close(); }
        else controller.enqueue(part.value);
      } catch (error) {
        if (cancelled) return;
        log(signal?.aborted ? "body_abort" : "body_error", {
          ...snapshot(), ...transportError(error), local_abort: Boolean(signal?.aborted),
        });
        sourceEnded = true; release(); controller.error(error);
      }
    },
    async cancel(reason) {
      cancelled = true;
      if (sourceEnded) return;
      log("body_cancel", {...snapshot(), local_abort: Boolean(signal?.aborted),
        cancel_reason: metadata.sse_error ? "provider_error" : protocolDone ? "protocol_done" : signal?.aborted ? "request_signal" : "consumer_cancel"});
      // Do not log reason: SDK/user cancellation reasons can contain credentials.
      try { await reader.cancel(reason); } finally { release(); }
    },
  }, {highWaterMark: 0});
  const body = guarded.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      firstChunkAt ??= performance.now(); lastChunkAt = performance.now(); chunks++;
      bytes += chunk.byteLength;
      if (sse || bytes <= MAX_BODY) pending += decoder.decode(chunk, {stream: true});
      else { pending = ""; truncated = true; }
      if (sse) {
        let end: number;
        while ((end = pending.indexOf("\n")) >= 0) { line(pending.slice(0, end)); pending = pending.slice(end + 1); }
        if (pending.length > MAX_BODY) { pending = ""; skipLine = true; truncated = true; }
      }
      controller.enqueue(chunk);
    },
    flush() {
      pending += decoder.decode();
      if (sse) { if (pending) line(pending); line(""); }
      else if (!truncated) inspect(pending);
      log("complete", snapshot());
    },
  }));
  return new Response(body, {status: response.status, statusText: response.statusText, headers: response.headers});
}

export function modelErrorFetch(base: typeof fetch): typeof fetch {
  return async (input, init) => {
    const requestId = randomUUID();
    const started = performance.now();
    const log = (stage: string, value: object = {}) => {
      try { emit({type: "dispatcher_model_response",
        stage, request_id: requestId, run_id: identifier(process.env.AGENT_DISPATCHER_RUN_ID),
        attempt: Number(process.env.AGENT_DISPATCHER_ATTEMPT) || undefined,
        elapsed_ms: Math.round(performance.now() - started), ...value});
      } catch { /* Best-effort diagnostics must never replace the original transport error. */ }
    };
    log("started", requestSummary(input, init));
    const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
    let response: Response;
    try { response = await base(input, init); }
    catch (error) {
      log("transport_error", {...transportError(error), local_abort: Boolean(signal?.aborted)});
      throw error;
    }
    const headersAt = performance.now();
    const requestIds: Record<string, string> = {};
    for (const name of REQUEST_HEADERS) {
      const value = identifier(response.headers.get(name));
      if (value) requestIds[name] = value;
    }
    log("headers", {http_status: response.status, ttfb_ms: Math.round(headersAt - started), upstream_request_ids: requestIds});
    if (response.ok) return observeResponse(response, log, started, headersAt, signal);
    // Bound consumption; oversized input is omitted as a whole so cutting an
    // echoed credential cannot defeat redaction.
    const reader = response.body?.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      if (reader) while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > MAX_BODY) { await reader.cancel(); break; }
        chunks.push(value);
      }
    } finally { reader?.releaseLock(); }
    let message = "Model gateway error body omitted (over 64 KiB)";
    let code: string | undefined;
    if (size <= MAX_BODY) {
      const bytes = Buffer.concat(chunks);
      message = redact(bytes.toString("utf8"));
      try {
        const parsed = JSON.parse(message);
        const error = parsed?.error ?? parsed;
        if (error && typeof error === "object") {
          message = String(error.message ?? "Model gateway request rejected");
          code = error.code ?? error.type;
        } else if (typeof error === "string") message = error;
      } catch { /* Plain-text gateway error. */ }
    }
    const fault = {
      http_status: response.status,
      message: redact(message).slice(0, 4096) || "Model request failed",
      upstream_code: code ? redact(String(code)).slice(0, 256) : null,
      retry_after: redact(response.headers.get("Retry-After") ?? "").slice(0, 128) || null,
    };
    log("error", fault);
    // The SDK/Pi's own error logs must not receive the unsanitized response.
    const headers = new Headers({ "Content-Type": "application/json" });
    if (fault.retry_after) headers.set("Retry-After", fault.retry_after);
    return new Response(JSON.stringify({ error: { message: fault.message, code: fault.upstream_code } }), {
      status: response.status, headers,
    });
  };
}
