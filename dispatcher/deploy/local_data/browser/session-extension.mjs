import {createHash} from 'node:crypto';
import {MAX_RESPONSE_BYTES, decodeJSON, BrowserServiceError, failure} from './browser-service-protocol.mjs';
export async function registerIdentitySessions(pi, {env = process.env, fetchImpl = globalThis.fetch} = {}) {
  const base = env.AGENT_DISPATCHER_WORKER_BASE_URL?.replace(/\/+$/, '');
  const policy = JSON.parse(env.AGENT_DISPATCHER_IDENTITY_SESSIONS);
  const runId = env.AGENT_DISPATCHER_RUN_ID;
  const attempt = Number(env.AGENT_DISPATCHER_ATTEMPT);
  if (!base || !env.AGENT_DISPATCHER_WORKER_TOKEN || !Number.isSafeInteger(attempt) || attempt < 1) throw new BrowserServiceError('invalid_request');
  const sites = Array.isArray(policy.sites) && policy.sites.length ? policy.sites : [policy.site];
  pi.registerTool({name: 'browser_session', label: 'Managed identity session',
    description: 'Use list to read verified project/site/account/version references. gateway_grant checks that the explicitly selected identity still passes its read-only baseline and returns a short-lived request header (name and value): HTTP requests through the project gateway that carry it get that identity\'s credentials added by the gateway, only for that exact site, and echoed credentials are masked in responses. Credentials are never returned; send requests without your own Cookie or Authorization. open creates an isolated managed browser from that exact snapshot and verifies its identity; call runs BetterWright browser code in the returned experiment; close releases it. These experiments never continue the operator live page; anonymous opens one with a clean jar. live_open exclusively continues the selected account operator page until close; only that account is blocked. It returns browser_busy while a browser Step holds the project browser. Use it for nonportable state or live callbacks. The legacy browser tool retains its project-wide lease. A 403 with a verified baseline is an authorization observation. identity_unverified or identity_stale means that identity no longer verifies: do not retry it; continue without it, or have the operator log the account in again, which publishes a new version to select explicitly. identity_degraded means the account\'s own role dropped below baseline: stop state-changing writes immediately and checkpoint for Decide without touching the other account. Scope is limited to the sites and accounts in this Run policy.',
    parameters: {type: 'object', properties: {
      action: {type: 'string', enum: ['list', 'gateway_grant', 'open', 'live_open', 'call', 'close']},
      site: {type: 'string', enum: sites},
      account: {type: 'string', enum: ['anonymous', ...policy.accounts]},
      version: {type: 'string', description: 'Exact version from list; required for gateway_grant and authenticated open.'},
      experiment: {type: 'string'}, code: {type: 'string'},
    }, required: ['action'], additionalProperties: false},
    execute: async (id, args, signal) => {
      const request_id = 'identity-' + createHash('sha256').update(`${runId}\0${attempt}\0${id}`).digest('hex');
      try {
        const response = await fetchImpl(base + '/browser', {method: 'POST', redirect: 'error',
          headers: {Authorization: 'Bearer ' + env.AGENT_DISPATCHER_WORKER_TOKEN, 'Content-Type': 'application/json'},
          body: JSON.stringify({operation: 'identity', attempt, request_id, arguments: args}),
          signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(60000)]) : AbortSignal.timeout(60000)});
        const chunks = []; let bytes = 0;
        for await (const chunk of response.body) {
          bytes += chunk.length;
          if (bytes > MAX_RESPONSE_BYTES) throw new BrowserServiceError('message_too_large');
          chunks.push(Buffer.from(chunk));
        }
        const envelope = decodeJSON(Buffer.concat(chunks), MAX_RESPONSE_BYTES);
        if (!response.ok || envelope.ok !== true) throw new BrowserServiceError(envelope.detail ?? envelope.error?.code);
        const result = envelope.result;
        if (Array.isArray(result?.content)) return result;
        return {content: [{type: 'text', text: JSON.stringify(result)}], details: result};
      } catch (error) {
        const result = failure(error instanceof BrowserServiceError ? error.code : 'result_unknown');
        return {content: [{type: 'text', text: result.error.message}], isError: true, details: result.error};
      }
    },
  });
}
