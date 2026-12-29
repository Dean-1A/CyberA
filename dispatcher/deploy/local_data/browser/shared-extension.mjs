import {createHash} from 'node:crypto';
import {nativeTools} from './native-tools.mjs';
import {MAX_COMMAND_BYTES, MAX_RESPONSE_BYTES, BrowserServiceError, decodeJSON, failure, isRecord, jsonBytes} from './browser-service-protocol.mjs';

export function workerConnection(env = process.env) {
  const base = (env.AGENT_DISPATCHER_WORKER_BASE_URL || '').replace(/\/+$/, '');
  let url;
  try { url = new URL(base); } catch { throw new BrowserServiceError('invalid_request'); }
  const runId = env.AGENT_DISPATCHER_RUN_ID || '';
  const attempt = Number(env.AGENT_DISPATCHER_ATTEMPT);
  const epoch = env.AGENT_DISPATCHER_BROWSER_EPOCH || '';
  const token = env.AGENT_DISPATCHER_WORKER_TOKEN;
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash
      || !/^proj_[a-f0-9]{32}\/[^/]+\/execute\//.test(runId)
      || !Number.isSafeInteger(attempt) || attempt < 1 || !token
      || !/^[A-Za-z0-9._:-]{1,128}$/.test(epoch)) throw new BrowserServiceError('invalid_request');
  return {url: `${base}/browser`, token, runId, attempt, epoch};
}

export async function browserRequest(connection, tool, args, toolCallId, {fetchImpl = globalThis.fetch, signal, timeoutMs = 65_000} = {}) {
  if (typeof toolCallId !== 'string' || !toolCallId) throw new BrowserServiceError('invalid_request');
  const requestId = 'tool-' + createHash('sha256').update(`${connection.runId}\0${connection.attempt}\0${toolCallId}`).digest('hex');
  const {account, ...nativeArgs} = args;
  if (tool === 'browser') {
    const fill = nativeArgs.fill_account;
    if (fill !== undefined) {
      if (Object.keys(nativeArgs).length !== 1 || !isRecord(fill) || Object.keys(fill).some(k => !['site','selector','field'].includes(k))
          || !['phone','email','password'].includes(fill.field)
          || typeof fill.site !== 'string' || typeof fill.selector !== 'string' || !fill.selector || fill.selector.length > 512) throw new BrowserServiceError('invalid_request');
    } else if (Object.hasOwn(nativeArgs, 'observe') ? nativeArgs.observe !== true || Object.keys(nativeArgs).length !== 1
      : typeof nativeArgs.code !== 'string' || !nativeArgs.code.trim()) throw new BrowserServiceError('invalid_request');
  }
  const body = {attempt: connection.attempt, request_id: requestId, epoch: connection.epoch,
    operation: 'call', arguments: {tool, account, arguments: nativeArgs}};
  if (jsonBytes(body) > MAX_COMMAND_BYTES) throw new BrowserServiceError('message_too_large');
  const timer = AbortSignal.timeout(timeoutMs);
  const requestSignal = signal ? AbortSignal.any([signal, timer]) : timer;
  try {
    const response = await fetchImpl(connection.url, {method: 'POST', redirect: 'error',
      headers: {'Authorization': `Bearer ${connection.token}`, 'Content-Type': 'application/json'},
      body: JSON.stringify(body), signal: requestSignal});
    const reader = response.body?.getReader();
    const chunks = [];
    let size = 0;
    if (reader) {
      try {
        while (true) {
          const {done, value} = await reader.read();
          if (done) break;
          size += value.length;
          if (size > MAX_RESPONSE_BYTES) { await reader.cancel(); throw new BrowserServiceError('message_too_large'); }
          chunks.push(Buffer.from(value));
        }
      } finally { reader.releaseLock(); }
    }
    const envelope = decodeJSON(Buffer.concat(chunks), MAX_RESPONSE_BYTES);
    if (!response.ok || envelope?.ok !== true) {
      // Python HTTP errors use {detail: code}; IPC failures use {error:{code}}.
      // Accept only a small code token, never server prose, HTML or credentials.
      const candidate = envelope?.error?.code ?? envelope?.detail;
      const code = typeof candidate === 'string' && /^[a-z][a-z_]{0,63}$/.test(candidate)
        ? candidate : 'transport_error';
      throw new BrowserServiceError(code);
    }
    const result = envelope.result;
    if (isRecord(result) && Array.isArray(result.content)) return result;
    return {content: [{type: 'text', text: JSON.stringify(result)}], details: result};
  } catch (error) {
    if (error instanceof BrowserServiceError) throw error;
    if (timer.aborted && requestSignal.reason === timer.reason) throw new BrowserServiceError('http_response_timeout');
    throw new BrowserServiceError('transport_error'); // No automatic retry, even after timeout.
  }
}

export async function registerSharedBrowser(pi, {env = process.env, createPiExtension, fetchImpl = globalThis.fetch} = {}) {
  const connection = workerConnection(env);
  let allowedAccounts = ['A', 'B'];
  if (env.AGENT_DISPATCHER_IDENTITY_SESSIONS) {
    try {
      const parsed = JSON.parse(env.AGENT_DISPATCHER_IDENTITY_SESSIONS);
      if (Array.isArray(parsed?.accounts) && parsed.accounts.length > 0) allowedAccounts = parsed.accounts;
    } catch { /* fall back to default enum; server enforces policy */ }
  }
  const defaultAccount = allowedAccounts[0];
  if (!createPiExtension) ({createPiExtension} = await import('betterwright/pi-extension'));
  // Metadata only. This sentinel cannot launch, attach or close any browser.
  const {tools, handlers} = nativeTools(createPiExtension, {browser: {vault: false}, closeBrowserOnShutdown: false});
  for (const [name, definition] of tools) {
    const parameters = {...definition.parameters, properties: {...definition.parameters.properties,
      account: {type: 'string', enum: allowedAccounts, description: `Project browser account, defaults to ${defaultAccount}.`}}};
    let description = definition.description;
    if (name === 'browser') {
      // Keep the native code form and a plain object schema for model providers.
      // The worker and browser service both validate the two mutually exclusive forms.
      parameters.required = (parameters.required ?? []).filter(key => key !== 'code');
      parameters.properties.fill_account = {type:'object',additionalProperties:false,required:['site','selector','field'],properties:{
        site:{type:'string',description:'Exact current origin, authorized in project account settings.'},
        selector:{type:'string',description:'Visible input CSS selector obtained from the current page.',maxLength:512},
        field:{type:'string',enum:['phone','email','password']},
      }};
      parameters.properties.observe = {type: 'boolean', enum: [true], description: 'Return URL and title only. Omit code and note. Available after an unknown action once prior work drains.'};
      description += ' {fill_account:{site,selector,field}} without code privately fills a configured login contact or the saved password for that site (field=password); values never pass through the model. Sign-up is not automated: registration happens in an operator takeover. Supply exactly one of code, fill_account or {observe:true} (optional account). Snippet API: use the pre-bound `page` directly (e.g. `await page.goto(url, {waitUntil:"domcontentloaded", timeout:15000})`, `page.evaluate(...)`, `snapshot()`); do not call `usePage(0).goto(...)`, `openPage(...)` (tabs are host-owned), or `context.cookies()` (use `page.evaluate(() => document.cookie)` or project traffic tools). After an unknown action, use {observe:true} once and then call save_checkpoint for a fresh lease rather than retrying code calls. page.on only supports console and pageerror; use project traffic tools for network responses.';
    }
    pi.registerTool({...definition, description, parameters, execute: async (id, args, signal) => {
      try {
        const effective = args?.account === undefined && defaultAccount !== 'A' ? {...args, account: defaultAccount} : args;
        return await browserRequest(connection, name, effective, id, {fetchImpl, signal});
      }
      catch (error) {
        const value = failure(error instanceof BrowserServiceError ? error.code : 'transport_error');
        return {content: [{type: 'text', text: value.error.message}], isError: true, details: value.error};
      }
    }});
  }
  pi.on('before_agent_start', event => {
    const base = handlers.get('before_agent_start')?.(event)?.systemPrompt ?? String(event.systemPrompt || '');
    return {systemPrompt: base + '\nUse account A (default) or B on browser, browser_evidence and browser_login. Each healthy account can retain its existing page across Steps. Check the acting identity on the site before comparing access. For navigation, prefer domcontentloaded with a short explicit wait (e.g. timeout:15000); long waits and sleeps consume the snippet budget. Use project traffic tools for network events. If the action outcome is unknown, never replay it. Use browser with {observe:true} for the same account, without code or note. This reads the current URL and title after safe recovery; a blank or changed page cannot establish whether an earlier action took effect. Further actions need a fresh Execute lease.'};
  });
  // No session_shutdown/agent_end forwarding: Run teardown never closes the browser service.
}
