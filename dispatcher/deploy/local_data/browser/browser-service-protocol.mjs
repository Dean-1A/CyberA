// Private browser service protocol. Error messages are fixed: never echo commands or secrets.
export const SOCKET_PATH = '/home/kali/.cyberagent-browser/browser-service.sock';
export const MAX_COMMAND_BYTES = 256 * 1024;
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const CALL_TIMEOUT_MS = 45_000;
export const CLIENT_TIMEOUT_MS = 55_000;
export const SHARED_TOOLS = Object.freeze(['browser', 'browser_evidence']);

const messages = Object.freeze({
  account_fill_unavailable: 'Account fill is unavailable. Check project account authorization, allowed login sites and configured fields; do not expose contact values or guess passwords.',
  identity_unverified: 'Identity baseline did not verify. Do not retry or republish; have the operator log this account in again and publish a new identity, or continue without it.',
  identity_degraded: 'Account role or privilege dropped below its published baseline. Stop state-changing actions on all test accounts and checkpoint for Decide; do not re-login or switch to the other account.',
  identity_stale: 'Identity version was replaced; select the current explicit reference.',
  identity_scope: 'Identity is only valid for its exact site.',
  identity_nonportable: 'State cannot be copied safely; use the operator live session.',
  invalid_request: 'Invalid browser request.',
  message_too_large: 'Browser message exceeds its size limit; do not replay an action.',
  project_mismatch: 'This browser belongs to another project.',
  operator_preparing: 'The operator is preparing a project account.',
  browser_busy: 'The project browser is assigned to another execution; wait for scheduling, not another login.',
  not_holder: 'This execution does not control the project browser.',
  stale_epoch: 'Browser control has changed; discard stale requests and observe again.',
  human_control: 'The browser is controlled by the operator; wait for handback.',
  release_pending: 'Previous browser actions have not finished; control has not been released.',
  request_conflict: 'The request identity was already used with different arguments.',
  request_limit: 'Browser request history is full; checkpoint before continuing.',
  result_unknown: 'The browser action outcome is unknown. Do not repeat it. In Execute, make a separate browser call with {observe:true} for the same account.',
  frame_unavailable: 'The current browser frame is unavailable. Human control is retained; request the next frame.',
  sdk_snippet_timeout: 'The BetterWright snippet timed out and its worker was lost. The action may have taken effect. Do not repeat it; use browser {observe:true} to inspect the recovered session.',
  sdk_response_timeout: 'BetterWright timed out waiting for its worker and restarted it. The action may have taken effect. Do not repeat it; use browser {observe:true} to inspect the recovered session.',
  sdk_generation_lost: 'The pinned BetterWright worker is no longer available. Do not repeat the action; use browser {observe:true} to inspect the recovered session.',
  service_action_timeout: 'The browser service deadline expired before a receipt was available. Do not repeat the action. Use browser {observe:true}; recovery waits for accepted work to finish.',
  action_receipt_unavailable: 'The browser ran but its result could not be delivered within protocol limits. Do not repeat the action. Use a separate browser {observe:true} call.',
  service_observation_required: 'This new action was not run. This lease is locked to browser {observe:true} after an unknown action; call {observe:true} once to check page state, then call save_checkpoint immediately to obtain a fresh Execute lease instead of retrying code calls.',
  service_recovery_pending: 'Recovery is pending: prior work has not drained or backend closure is unconfirmed. Wait, then make a new browser {observe:true} call. Do not repeat the original action.',
  service_release_required: 'Control must be released before this browser can be observed in a new Execute lease. Do not repeat the original action or request another login.',
  backend_unavailable: 'The project browser backend is unavailable.',
  service_closed: 'The project browser service is closing or closed.',
  unsupported_operation: 'This browser operation is not supported.',
  transport_error: 'Browser transport failed; an action may have executed. Do not automatically replay it.',
  timeout: 'Browser response timed out; an action may have executed. Do not automatically replay it.',
  http_response_timeout: 'Timed out waiting for the managed browser HTTP response. The action may have executed. Do not repeat it; use a separate browser {observe:true} call.',
});

const knownCode = code => typeof code === 'string' && Object.hasOwn(messages, code);
export class BrowserServiceError extends Error {
  constructor(code) { super(knownCode(code) ? messages[code] : messages.result_unknown); this.name = 'BrowserServiceError'; this.code = knownCode(code) ? code : 'result_unknown'; }
}
export const failure = code => ({ok: false, error: {code: knownCode(code) ? code : 'result_unknown', message: knownCode(code) ? messages[code] : messages.result_unknown}});
export const success = result => ({ok: true, result});
export function publicFailure(error) { return failure(error instanceof BrowserServiceError ? error.code : 'result_unknown'); }
export const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export function jsonBytes(value) { return Buffer.byteLength(JSON.stringify(value)); }
export function decodeJSON(bytes, limit = MAX_COMMAND_BYTES) {
  if (bytes.length > limit) throw new BrowserServiceError('message_too_large');
  try { return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes)); }
  catch { throw new BrowserServiceError('invalid_request'); }
}
export function validateCommand(input) {
  const allowed = new Set(['operation', 'project_id', 'run_id', 'attempt', 'epoch', 'request_id', 'arguments']);
  const operations = ['claim', 'prepare', 'call', 'status', 'takeover', 'human', 'handback', 'release', 'close', 'identity', 'identity_release', 'identity_inject'];
  if (!isRecord(input) || Object.keys(input).some(key => !allowed.has(key)) || !operations.includes(input.operation)
      || !/^proj_[a-f0-9]{32}$/.test(input.project_id || '')
      || typeof input.run_id !== 'string' || input.run_id.length > 256
      || !input.run_id.startsWith(input.project_id + '/') || !/^[A-Za-z0-9._:/-]+$/.test(input.run_id)
      || !Number.isSafeInteger(input.attempt) || input.attempt < 1
      || (input.arguments !== undefined && !isRecord(input.arguments))
      || (input.epoch !== undefined && (typeof input.epoch !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(input.epoch)))
      || (input.request_id !== undefined && (typeof input.request_id !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(input.request_id)))) {
    throw new BrowserServiceError('invalid_request');
  }
  if (jsonBytes(input) > MAX_COMMAND_BYTES) throw new BrowserServiceError('message_too_large');
  return {...input, arguments: input.arguments || {}};
}
export async function deadline(promise, milliseconds, code = 'timeout') {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new BrowserServiceError(code)), milliseconds); })]); }
  finally { clearTimeout(timer); }
}
