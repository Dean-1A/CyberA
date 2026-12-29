import assert from 'node:assert/strict';
import {test} from 'node:test';
import {setImmediate as turn} from 'node:timers/promises';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {BrowserService} from './browser-service-core.mjs';
import {guardedSDK, humanCode} from './browser-service-backend.mjs';
import {runtimeIdentity} from './browser-identity.mjs';
import {MAX_COMMAND_BYTES, MAX_RESPONSE_BYTES, BrowserServiceError} from './browser-service-protocol.mjs';

const project = 'proj_' + 'a'.repeat(32);
const run = step => `${project}/g001/execute/${step}`;
const base = (operation, step = 'i001', extra = {}) => ({operation, project_id: project, run_id: run(step), attempt: 1, ...extra});
const preparation = (ticket, account = 'A', extra = {}) => base('prepare', `manual-${ticket}`, {
  request_id: ticket, arguments: {account, ticket, ...extra},
});
function deferred() { let resolve; const promise = new Promise(r => { resolve = r; }); return {promise, resolve}; }
function fakeTimers() {
  let time = 1_700_000_000_000;
  const tickets = [];
  return {
    tickets, now: () => time,
    setTimer(fn, ms) { const ticket = {fn, at: time + ms, cleared: false, unref() {}}; tickets.push(ticket); return ticket; },
    clearTimer(ticket) { if (ticket) ticket.cleared = true; },
    advance(ms) { time += ms; for (const ticket of tickets) if (!ticket.cleared && ticket.at <= time) ticket.fn(); },
  };
}
function fixture(options = {}) {
  const state = {created: 0, calls: [], human: [], closed: 0, page: 'signed-out'};
  const backend = {async call(tool, args) { state.calls.push({tool, args}); if (args.login) state.page = 'signed-in'; return {content: [{type: 'text', text: state.page}]}; },
    async human(args) { state.human.push(args.action); return args.action === 'screenshot' ? {image: 'fixture', mimeType: 'image/png'} : {performed: true}; },
    async takeover() {}, async handback() {}, async close() { state.closed++; }};
  const service = new BrowserService({backendFactory: async () => { state.created++; return backend; }, log: () => {}, ...options});
  const claim = async (step = 'i001', extra = {}) => (await service.dispatch(base('claim', step, extra))).result;
  const call = (lease, id, args = {}, step = 'i001') => service.dispatch(base('call', step, {epoch: lease.epoch, request_id: id, arguments: {tool: 'browser', arguments: Object.hasOwn(args, 'observe') ? args : {code: 'return 1;', ...args}}}));
  return {service, backend, state, claim, call};
}

test('failed cold backend initialization fences mutations until a new lease', async () => {
  let created = 0;
  const f = fixture({backendFactory: async () => {
    if (++created === 1) throw new Error('cold start failed');
    return {call: async () => ({ready: true}), close: async () => {}};
  }});
  const a = await f.claim();
  assert.equal((await f.call(a, 'first')).ok, false);
  assert.equal((await f.call(a, 'no-retry')).error.code, 'service_observation_required');
  assert.equal(created, 1);
  assert.equal((await f.service.dispatch(base('release', 'i001', {epoch: a.epoch}))).ok, true);
  const b = await f.claim('i002');
  assert.notEqual(a.epoch, b.epoch);
  assert.equal((await f.call(b, 'fresh', {}, 'i002')).ok, true);
  assert.equal(created, 2);
  assert.equal((await f.call(a, 'stale')).ok, false);
});

test('dead SDK generation is closed after drain; successor gets a fresh guard, not replay', async () => {
  let created = 0, closed = 0, refuseClose = true;
  const calls = [];
  const f = fixture({backendFactory: async identity => {
    const instance = ++created;
    assert.equal(identity.project_id, project);
    const sdk = {_workerGeneration: 0, _closed: false, _process: null,
      async _start() { this._process ||= {exitCode: null, signalCode: null}; this._workerGeneration ||= 1; },
      async run(code) {
        await this._start(); calls.push([instance, code]);
        if (code === 'die') { this._process = null; return {ok: false}; }
        return {ok: true};
      }};
    const guard = guardedSDK(sdk, identity.session_id);
    return {call: async (_tool, args) => guard.run(args.code),
      async release() {}, async close() { if (refuseClose) throw Error('still alive'); closed++; }};
  }});
  const a = await f.claim();
  assert.equal((await f.call(a, 'dies', {code: 'die'})).error.code, 'sdk_generation_lost');
  assert.equal((await f.service.dispatch(base('release', 'i001', {epoch: a.epoch}))).error?.code, 'release_pending');
  assert.equal((await f.service.dispatch(base('claim', 'i002'))).error.code, 'browser_busy');
  refuseClose = false;
  assert.equal((await f.service.dispatch(base('release', 'i001', {epoch: a.epoch}))).ok, true);
  const b = await f.claim('i002');
  assert.notEqual(b.epoch, a.epoch); assert.notEqual(b.session_id, a.session_id);
  assert.equal((await f.call(a, 'late', {code: 'replay'})).ok, false);
  assert.equal((await f.call(b, 'new-action', {code: 'fresh'}, 'i002')).ok, true);
  assert.equal(created, 2); assert.equal(closed, 1);
  assert.deepEqual(calls, [[1, 'return {ready:true};'], [1, 'die'], [2, 'return {ready:true};'], [2, 'fresh']]);
});

test('cold browser service restart changes epoch but keeps project profile identity and rejects old actions', async () => {
  const old = fixture(); const a = await old.claim();
  const fresh = fixture();
  assert.equal((await fresh.call(a, 'old-before-claim')).error.code, 'not_holder');
  const b = await fresh.claim();
  assert.notEqual(b.epoch, a.epoch); assert.notEqual(b.session_id, a.session_id);
  assert.equal((await fresh.call(a, 'old-after-claim')).error.code, 'stale_epoch');
  const identity = step => runtimeIdentity({AGENT_DISPATCHER_RUN_ID: run(step)});
  assert.equal(identity('i001').home, identity('service').home);
  assert.equal(identity('i001').profile, identity('service').profile);
  const foreign = runtimeIdentity({AGENT_DISPATCHER_RUN_ID: `proj_${'b'.repeat(32)}/g001/execute/i001`});
  assert.notEqual(identity('service').home, foreign.home);
  assert.equal(fresh.state.calls.length, 0);
});

test('failed lifecycle close is retryable, but an in-flight close is never duplicated', async () => {
  const f = fixture(); const a = await f.claim(); await f.call(a, 'open');
  let closes = 0; const gate = deferred();
  f.backend.close = async () => { if (++closes === 1) throw Error('close failed'); await gate.promise; };
  assert.equal((await f.service.close()).ok, false);
  const retry = f.service.close(); await turn();
  const duplicate = f.service.close(); await turn();
  assert.equal(closes, 2);
  gate.resolve();
  assert.equal((await retry).ok, true); assert.equal((await duplicate).ok, true);
});

test('claim is lazy, idempotent, project-bound and exclusive', async () => {
  const f = fixture(); const lease = await f.claim();
  assert.equal(f.state.created, 0);
  assert.equal((await f.claim()).epoch, lease.epoch);
  assert.equal((await f.service.dispatch(base('claim', 'i002'))).error.code, 'browser_busy');
  const foreign = 'proj_' + 'b'.repeat(32);
  assert.equal((await f.service.dispatch({...base('claim'), project_id: foreign, run_id: `${foreign}/g001/execute/i001`})).error.code, 'project_mismatch');
});

test('release before the first claim binds the project and fences the late claim', async () => {
  const f = fixture();
  assert.equal((await f.service.dispatch(base('release'))).result.released, true);
  assert.equal(f.service.status().project_id, project);
  assert.equal((await f.service.dispatch(base('claim'))).error.code, 'stale_epoch');
  assert.equal(f.state.created, 0);
  const next = await f.service.dispatch(base('claim', 'i002'));
  assert.equal(next.ok, true);
});

test('release of an absent A fences A without revoking current B', async () => {
  const f = fixture(); const b = await f.claim('i002');
  assert.equal((await f.service.dispatch(base('release', 'i001'))).result.released, true);
  assert.equal(f.service.status().run_id, run('i002'));
  assert.equal(f.service.status().epoch, b.epoch);
  assert.equal((await f.service.dispatch(base('claim', 'i001'))).error.code, 'stale_epoch');
  assert.equal((await f.call(b, 'still-owned', {}, 'i002')).ok, true);
  await f.service.dispatch(base('release', 'i002', {epoch: b.epoch}));
  assert.equal((await f.service.dispatch(base('claim', 'i001'))).error.code, 'stale_epoch');
});

test('release preserves the backend, page and identity for the next Run', async () => {
  const f = fixture(); const a = await f.claim();
  await f.call(a, 'login', {login: true});
  assert.equal((await f.service.dispatch(base('release', 'i001', {epoch: a.epoch}))).result.released, true);
  const b = await f.claim('i002');
  assert.notEqual(a.epoch, b.epoch);
  assert.equal(a.session_id, b.session_id);
  assert.equal((await f.call(b, 'read', {}, 'i002')).result.content[0].text, 'signed-in');
  assert.equal(f.state.created, 1); assert.equal(f.state.closed, 0);
  assert.equal((await f.call(a, 'late')).error.code, 'not_holder');
  assert.equal((await f.service.dispatch(base('release', 'i001'))).result.released, true);
  assert.equal(f.service.status().run_id, run('i002'));
});

test('release waits for native adapter reset, and duplicate releases reset only once', async () => {
  const f = fixture(); const lease = await f.claim(); await f.call(lease, 'login', {login: true});
  const reset = deferred(); let resets = 0;
  f.backend.release = async () => { resets++; await reset.promise; };
  const first = f.service.dispatch(base('release', 'i001', {epoch: lease.epoch}));
  await turn();
  const second = f.service.dispatch(base('release', 'i001', {epoch: lease.epoch}));
  assert.equal(resets, 1);
  assert.equal((await f.service.dispatch(base('claim', 'i002'))).error.code, 'browser_busy');
  reset.resolve(); assert((await first).result.released); assert((await second).result.released);
  const next = await f.claim('i002');
  assert.equal((await f.call(next, 'read', {}, 'i002')).result.content[0].text, 'signed-in');
  assert.equal(f.state.created, 1); assert.equal(f.state.closed, 0);
});

test('human expiry fences new input, drains the current input, then safely restores AI', async () => {
  const timers = fakeTimers(); const f = fixture(timers); const lease = await f.claim();
  await f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'take', arguments: {expires_at: timers.now() / 1000 + 1}}));
  const input = deferred();
  f.backend.human = async () => { f.state.human.push('input'); await input.promise; return {performed: true}; };
  const active = f.service.dispatch(base('human', 'i001', {epoch: lease.epoch, request_id: 'input', arguments: {action: 'type', text: 'fixture'}}));
  await turn(); timers.advance(1001);
  assert.equal(f.service.status().control, 'handing_back');
  assert.equal((await f.service.dispatch(base('human', 'i001', {epoch: lease.epoch, request_id: 'late', arguments: {action: 'click'}}))).error.code, 'human_control');
  assert.equal((await f.call(lease, 'still-wait')).error.code, 'human_control');
  input.resolve(); await active; await f.service.tail;
  assert.equal(f.service.status().control, 'ai'); assert.equal(f.service.status().human_expires_at, null);
  assert.equal((await f.call(lease, 'continue')).ok, true);
  assert.equal(f.state.created, 1); assert.equal(f.state.closed, 0);
});

test('expired takeover cannot resurrect human control when its backend call finishes late', async () => {
  const timers = fakeTimers(); const f = fixture(timers); const lease = await f.claim();
  const gate = deferred(); f.backend.takeover = async () => gate.promise;
  const takeover = f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'take', arguments: {expires_at: timers.now() / 1000 + 1}}));
  await turn(); timers.advance(1001); gate.resolve();
  assert.equal((await takeover).error.code, 'human_control');
  await f.service.tail; assert.equal(f.service.status().control, 'ai');
});

test('handback, release and close clear timers; a queued old timer cannot change a new lease or takeover', async () => {
  const timers = fakeTimers(); const f = fixture(timers); const a = await f.claim();
  await f.service.dispatch(base('takeover', 'i001', {epoch: a.epoch, request_id: 'a-take'}));
  const oldA = timers.tickets.at(-1);
  await f.service.dispatch(base('release', 'i001', {epoch: a.epoch})); assert.equal(oldA.cleared, true);
  const b = await f.claim('i002');
  await f.service.dispatch(base('takeover', 'i002', {epoch: b.epoch, request_id: 'b-take'}));
  oldA.fn(); await f.service.tail; assert.equal(f.service.status().human, true);
  const oldB = timers.tickets.at(-1);
  await f.service.dispatch(base('handback', 'i002', {epoch: b.epoch, request_id: 'b-back'})); assert.equal(oldB.cleared, true);
  await f.service.dispatch(base('takeover', 'i002', {epoch: b.epoch, request_id: 'b-take-again'}));
  oldB.fn(); await f.service.tail; assert.equal(f.service.status().human, true);
  const finalTimer = timers.tickets.at(-1);
  await f.service.dispatch(base('close', 'i002')); assert.equal(finalTimer.cleared, true);
  finalTimer.fn(); assert.equal(f.service.status().closed, true); assert.equal(f.service.status().run_id, null);
});

test('takeover consumes a bounded Unix deadline and duplicate requests do not renew it', async () => {
  const timers = fakeTimers(); const f = fixture(timers); const lease = await f.claim();
  for (const expires_at of [timers.now() / 1000 - 1, timers.now() / 1000 + 1801, 'bad']) {
    assert.equal((await f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'invalid', arguments: {expires_at}}))).error.code, 'invalid_request');
  }
  const expires_at = timers.now() / 1000 + 30;
  const command = base('takeover', 'i001', {epoch: lease.epoch, request_id: 'valid', arguments: {expires_at}});
  assert.equal((await f.service.dispatch(command)).result.human_expires_at, expires_at);
  await f.service.dispatch(command); assert.equal(timers.tickets.length, 1);
  await f.service.dispatch(base('release', 'i001', {epoch: lease.epoch}));
});

test('same request ID deduplicates pending and completed actions; conflicting reuse rejects', async () => {
  const f = fixture(); const lease = await f.claim(); const gate = deferred();
  f.backend.call = async () => { f.state.calls.push('write'); await gate.promise; return {saved: true}; };
  const a = f.call(lease, 'write', {a: 1}); const b = f.call(lease, 'write', {a: 1});
  await turn(); assert.equal(f.state.calls.length, 1);
  assert.equal((await f.call(lease, 'write', {a: 2})).error.code, 'request_conflict');
  gate.resolve(); assert.deepEqual(await a, await b);
  assert.deepEqual(await f.call(lease, 'write', {a: 1}), await a);
  assert.equal(f.state.calls.length, 1);
});

test('release fences new and queued calls before draining in-flight work', async () => {
  const f = fixture(); const lease = await f.claim(); const gate = deferred();
  f.backend.call = async () => { f.state.calls.push('action'); await gate.promise; return {done: true}; };
  const inFlight = f.call(lease, 'first'); await turn();
  const queued = f.call(lease, 'queued');
  let released = false;
  const release = f.service.dispatch(base('release', 'i001')).then(r => { released = r.result.released; return r; });
  assert.equal((await f.call(lease, 'new')).error.code, 'release_pending');
  assert.equal((await f.service.dispatch(base('claim', 'i002'))).error.code, 'browser_busy');
  await turn(); assert.equal(released, false);
  gate.resolve(); await inFlight;
  assert.equal((await queued).error.code, 'release_pending');
  await release; assert.equal(released, true); assert.equal(f.state.calls.length, 1);
});

test('takeover drains current work, freezes AI, then human and handback use the same backend', async () => {
  const f = fixture(); const lease = await f.claim(); const gate = deferred();
  f.backend.call = async () => { await gate.promise; return {done: true}; };
  const inFlight = f.call(lease, 'first'); await turn();
  const queued = f.call(lease, 'queued');
  const takeover = f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'take'}));
  assert.equal((await f.call(lease, 'new')).error.code, 'human_control');
  gate.resolve(); await inFlight;
  assert.equal((await queued).error.code, 'human_control');
  assert.equal((await takeover).result.human, true);
  const input = base('human', 'i001', {epoch: lease.epoch, request_id: 'type', arguments: {action: 'type', text: 'invented'}});
  assert.equal((await f.service.dispatch(input)).ok, true);
  await f.service.dispatch(input); assert.deepEqual(f.state.human, ['type']);
  const shot = await f.service.dispatch(base('human', 'i001', {epoch: lease.epoch, arguments: {action: 'screenshot'}}));
  assert.equal(shot.result.mimeType, 'image/png');
  const back = await f.service.dispatch(base('handback', 'i001', {epoch: lease.epoch, request_id: 'back'}));
  assert.equal(back.result.human, false);
  assert.equal(f.state.created, 1);
});

test('timeout is unknown, never replayed, and never falsely acknowledges release', async () => {
  const f = fixture({actionTimeoutMs: 10, drainTimeoutMs: 10}); const lease = await f.claim(); const gate = deferred();
  f.backend.call = async () => { f.state.calls.push('write'); await gate.promise; return {saved: true}; };
  assert.equal((await f.call(lease, 'write')).error.code, 'service_action_timeout');
  assert.equal((await f.call(lease, 'write')).error.code, 'service_action_timeout');
  assert.equal((await f.service.dispatch(base('release', 'i001', {epoch: lease.epoch}))).error.code, 'release_pending');
  assert.equal((await f.service.dispatch(base('claim', 'i002'))).error.code, 'browser_busy');
  gate.resolve(); await turn();
  assert.equal((await f.service.dispatch(base('release', 'i001'))).result.released, true);
  assert.equal(f.state.calls.length, 1);
});

test('concurrent frame polls share one screenshot only after exact lease and ticket authorization', async () => {
  const f = fixture(), lease = await f.claim(), gate = deferred();
  let shots = 0;
  f.backend.human = async () => { shots++; await gate.promise; return {image: 'shared-frame', mimeType: 'image/png'}; };
  const send = (operation, request_id, arguments_, extra = {}) => f.service.dispatch(base(operation, 'i001', {
    epoch: lease.epoch, request_id, arguments: {account: 'A', ticket: 'ticket', ...arguments_}, ...extra,
  }));
  assert((await send('takeover', 'ticket')).ok);
  assert.equal(f.service.status().human_ticket, 'ticket');
  const first = send('human', undefined, {action: 'screenshot'});
  const second = send('human', 'another-frame', {action: 'screenshot'});
  await turn();
  assert.equal(shots, 1);
  assert.equal((await send('human', undefined, {action: 'screenshot'}, {epoch: 'old'})).error.code, 'stale_epoch');
  assert.equal((await send('human', undefined, {action: 'screenshot', ticket: 'old-ticket'})).error.code, 'human_control');
  gate.resolve();
  const frames = await Promise.all([first, second]);
  assert.deepEqual(frames[0], frames[1]);
  assert.equal(frames[0].result.image, 'shared-frame');
  assert.equal(lease.epoch, f.service.status().epoch);
  assert.equal(f.service.lease.requests.size, 1); // Only takeover enters the mutation ledger.
  assert((await send('human', undefined, {action: 'screenshot'})).ok);
  assert.equal(shots, 2); // A settled frame is not a persistent image cache.
});

test('successful frame polls stay out of diagnostics', async () => {
  const logs = [], f = fixture({log: event => logs.push(event)});
  const lease = await f.claim();
  assert((await f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'take'}))).ok);
  logs.length = 0;
  assert((await f.service.dispatch(base('human', 'i001', {epoch: lease.epoch, arguments: {action: 'screenshot'}}))).ok);
  await f.service.tail;
  assert.deepEqual(logs, []);
});

test('a screenshot deadline keeps the single flight until actual drain and never queues more frames', async () => {
  const logs = [], f = fixture({actionTimeoutMs: 15, drainTimeoutMs: 15, log: event => logs.push(event)});
  const lease = await f.claim(), gate = deferred();
  let shots = 0;
  f.backend.human = async () => { shots++; await gate.promise; return {image: 'late', mimeType: 'image/png'}; };
  assert((await f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'take'}))).ok);
  const shot = () => f.service.dispatch(base('human', 'i001', {epoch: lease.epoch, arguments: {action: 'screenshot'}}));
  const first = shot(), duplicate = shot();
  assert.equal((await first).error.code, 'frame_unavailable');
  assert.equal((await duplicate).error.code, 'frame_unavailable');
  const flight = f.service.lease.screenshot, tail = f.service.tail;
  assert(flight);
  for (let n = 0; n < 5; n++) assert.equal((await shot()).error.code, 'frame_unavailable');
  assert.equal(f.service.lease.screenshot, flight);
  assert.equal(f.service.tail, tail);
  assert.equal(shots, 1);
  const timeout = logs.find(event => event.action === 'screenshot' && event.phase === 'timeout');
  assert.equal(timeout.execution, 'started');
  assert.equal(timeout.code, 'frame_unavailable');
  assert.equal(f.service.status().uncertain, false);
  assert.equal(f.service.status().human, true);
  gate.resolve(); await f.service.tail;
  assert((await shot()).ok);
  assert((await f.service.dispatch(base('human', 'i001', {epoch: lease.epoch,
    request_id: 'click-after-frame-timeout', arguments: {action: 'click', x: 1, y: 1}}))).ok);
  assert((await f.service.dispatch(base('handback', 'i001', {epoch: lease.epoch, request_id: 'back'}))).ok);
  assert.equal(f.service.status().human, false);
  assert.equal(f.state.closed, 0);
  assert(logs.some(event => event.action === 'screenshot' && event.phase === 'settled'));
});

test('handback discards an in-flight old frame before a new account ticket can receive one', async () => {
  const f = fixture(), lease = await f.claim(), gate = deferred(), started = deferred();
  f.backend.human = async () => { started.resolve(); await gate.promise; return {image: 'frame', mimeType: 'image/png'}; };
  const send = (operation, request_id, account, ticket, action) => f.service.dispatch(base(operation, 'i001', {
    epoch: lease.epoch, request_id, arguments: {account, ticket, ...(action ? {action} : {})},
  }));
  assert((await send('takeover', 'a-ticket', 'A', 'a-ticket')).ok);
  const oldFrame = send('human', undefined, 'A', 'a-ticket', 'screenshot');
  await started.promise;
  const back = send('handback', 'a-back', 'A', 'a-ticket');
  assert.equal(f.service.status().human_ticket, null);
  gate.resolve();
  assert.equal((await oldFrame).error.code, 'human_control');
  assert((await back).ok);
  assert((await send('takeover', 'b-ticket', 'B', 'b-ticket')).ok);
  assert.equal(f.service.status().human_account, 'B');
  assert.equal(f.service.status().human_ticket, 'b-ticket');
  assert.equal((await send('human', undefined, 'A', 'a-ticket', 'screenshot')).error.code, 'human_control');
  assert((await send('human', undefined, 'B', 'b-ticket', 'screenshot')).ok);
});

test('unknown human mutations remain fenced, deduplicated and absent from diagnostics', async () => {
  const logs = [], f = fixture({actionTimeoutMs: 15, log: event => logs.push(event)});
  const lease = await f.claim(), gate = deferred();
  let mutations = 0;
  f.backend.human = async () => { mutations++; await gate.promise; throw new Error('password=fixture-secret'); };
  assert((await f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'take'}))).ok);
  const input = base('human', 'i001', {epoch: lease.epoch, request_id: 'type', arguments: {action: 'type', text: 'fixture-secret'}});
  assert.equal((await f.service.dispatch(input)).error.code, 'result_unknown');
  assert.equal((await f.service.dispatch(input)).error.code, 'result_unknown');
  assert.equal((await f.service.dispatch({...input, request_id: 'second'})).error.code, 'result_unknown');
  assert.equal((await f.call(lease, 'ai-action')).error.code, 'result_unknown');
  assert.equal((await f.call(lease, 'ai-observe', {observe: true})).error.code, 'service_release_required');
  assert.equal(f.service.status().uncertain, true);
  assert.equal(mutations, 1);
  gate.resolve(); await f.service.tail;
  assert.equal(mutations, 1);
  assert.deepEqual(logs.filter(event => event.request_id === 'type').map(event => event.phase), ['queued', 'started', 'timeout', 'settled']);
  const diagnostic = logs.find(event => event.request_id === 'type' && event.phase === 'settled');
  assert.equal(diagnostic.code, 'result_unknown');
  assert.equal(diagnostic.run_id, run('i001'));
  assert.equal(diagnostic.attempt, 1);
  assert.equal(diagnostic.epoch, lease.epoch);
  assert.equal(diagnostic.account, 'A');
  assert.equal(JSON.stringify(logs).includes('fixture-secret'), false);
});

test('stale epochs, retired attempts and missing mutation IDs fail closed', async () => {
  const f = fixture(); const lease = await f.claim('i001', {attempt: 2});
  const c = base('call', 'i001', {attempt: 2, epoch: lease.epoch, arguments: {tool: 'browser', arguments: {}}});
  assert.equal((await f.service.dispatch(c)).error.code, 'invalid_request');
  assert.equal((await f.service.dispatch({...c, request_id: 'x', epoch: 'old'})).error.code, 'stale_epoch');
  assert.equal((await f.service.dispatch(base('release', 'i001', {attempt: 2, epoch: 'old'}))).error.code, 'stale_epoch');
  await f.service.dispatch(base('release', 'i001', {attempt: 2}));
  assert.equal((await f.service.dispatch(base('claim', 'i001', {attempt: 2}))).error.code, 'stale_epoch');
  assert.equal((await f.service.dispatch(base('claim', 'i001', {attempt: 1}))).error.code, 'stale_epoch');
});

test('backend exceptions are sanitized and cannot invite implicit replay', async () => {
  const f = fixture(); const lease = await f.claim();
  f.backend.call = async () => { throw new Error('password=fake-secret-token'); };
  const response = await f.call(lease, 'boom');
  assert.equal(response.error.code, 'result_unknown');
  assert(!JSON.stringify(response).includes('fake-secret'));
  assert.equal(f.service.status().uncertain, true);
});

test('request history is bounded without evicting deduplication records', async () => {
  const f = fixture({maxRequests: 2}); const lease = await f.claim();
  await f.call(lease, 'one'); await f.call(lease, 'two');
  assert.equal((await f.call(lease, 'three')).error.code, 'request_limit');
  assert.equal((await f.call(lease, 'one')).ok, true);
  assert.equal(f.state.calls.length, 2);
});

test('close belongs to project lifecycle, drains and closes once', async () => {
  const f = fixture(); const lease = await f.claim(); await f.call(lease, 'open');
  assert.equal((await f.service.dispatch(base('close'))).result.closed, true);
  await f.service.dispatch(base('close'));
  assert.equal(f.state.closed, 1);
  assert.equal((await f.service.dispatch(base('claim', 'i002'))).error.code, 'service_closed');
});

test('handback fences queued secrets, stale frames and late clicks across account tickets in the same epoch', async () => {
  const started = deferred(), drain = deferred();
  const inputs = [];
  const f = fixture({backendFactory: ({account}) => ({
    async human({action}) {
      inputs.push([account, action]);
      if (action === 'click') { started.resolve(); await drain.promise; }
      return {performed: true};
    },
    async call() { return account; },
  })});
  const lease = await f.claim();
  const send = (operation, id, account, ticket, extra = {}) => f.service.dispatch(base(operation, 'i001', {
    epoch: lease.epoch, request_id: id, arguments: {account, ticket, ...extra},
  }));
  assert((await send('takeover', 't1', 'A', 't1')).ok);
  const clicking = send('human', 'first', 'A', 't1', {action:'click'});
  await started.promise;
  const secret = send('human', 'queued', 'A', 't1', {action:'type', text:'fixture-only'});
  const leaving = send('handback', 'return', 'A', 't1');
  assert.equal((await f.call(lease, 'ai-too-soon')).error.code, 'human_control');
  drain.resolve();
  assert((await clicking).ok);
  assert.equal((await secret).error.code, 'human_control');
  assert((await leaving).ok);
  assert((await send('takeover', 't2', 'B', 't2')).ok);
  for (const [account, ticket] of [['A','t1'], ['B','t1'], ['A','t2']]) {
    for (const action of ['screenshot', 'click', 'type', 'navigate'])
      assert.equal((await send('human', account + ticket + action, account, ticket, {action})).error.code, 'human_control');
  }
  assert.equal((await send('handback', 'late-return', 'A', 't1')).error.code, 'human_control');
  assert((await send('human', 'view-b', 'B', 't2', {action:'screenshot'})).ok);
  assert.deepEqual(inputs, [['A','click'], ['B','screenshot']]);
});

test('an idle preparation expires and a waiting Execute can claim the same project', async () => {
  const timers = fakeTimers(), f = fixture(timers);
  const preparation = await f.service.dispatch(base('prepare', 'manual', {
    request_id: 'ticket', arguments: {account:'B', ticket:'ticket', expires_at: timers.now()/1000 + 1},
  }));
  assert.equal(preparation.result.human_account, 'B');
  assert.equal((await f.service.dispatch(base('claim'))).error.code, 'operator_preparing');
  timers.advance(1001); await f.service.tail;
  const lease = await f.claim();
  assert(lease.epoch && lease.epoch !== preparation.result.epoch);
  assert((await f.call(lease, 'new-step')).ok);
  assert.equal(f.state.closed, 0);
});

test('preparation never preempts a browser that a Run holds', async () => {
  const timers = fakeTimers(), f = fixture(timers);
  const lease = await f.claim();
  const preparation = await f.service.dispatch(base('prepare', 'manual', {
    request_id: 'ticket', arguments: {account:'A', ticket:'ticket', expires_at: timers.now()/1000 + 60},
  }));
  assert.equal(preparation.error.code, 'browser_busy');
  const status = f.service.status();
  assert.equal(status.control, 'ai');
  assert.equal(status.run_id, run('i001'));
  assert((await f.call(lease, 'still-mine')).ok);
});

test('a lost preparation reply replays the exact active ticket without another takeover', async () => {
  const f = fixture(), gate = deferred();
  let takeovers = 0;
  f.backend.takeover = async () => { takeovers++; await gate.promise; };
  const command = preparation('ticket', 'B', {entry_url: 'https://fixture.invalid/login'});
  const first = f.service.dispatch(command), retry = f.service.dispatch(command);
  await turn();
  assert.equal(takeovers, 1);
  assert.equal((await f.service.dispatch({...command, arguments: {...command.arguments, entry_url: 'https://fixture.invalid/other'}})).error.code, 'request_conflict');
  gate.resolve();
  const receipt = await first;
  assert(receipt.ok);
  assert.deepEqual(await retry, receipt);
  assert.deepEqual(await f.service.dispatch(command), receipt);
  assert.equal(takeovers, 1);
  assert.equal(f.service.status().human_ticket, 'ticket');
  assert.equal(f.state.created, 1);
});

test('standalone handback receipts survive release and never affect a newer service', async () => {
  const f = fixture(), gate = deferred();
  const command = preparation('ticket', 'B');
  const prepared = (await f.service.dispatch(command)).result;
  let handbacks = 0;
  f.backend.handback = async () => { handbacks++; await gate.promise; };
  const handback = {...command, operation: 'handback', request_id: 'return-ticket', epoch: prepared.epoch};
  const first = f.service.dispatch(handback), retry = f.service.dispatch(handback);
  await turn(); assert.equal(handbacks, 1);
  gate.resolve();
  const receipt = await first;
  assert.equal(receipt.result.control, 'idle');
  assert.deepEqual(await retry, receipt);
  const next = await f.claim('i002');
  const current = f.service.status();
  assert.deepEqual(await f.service.dispatch(handback), receipt);
  assert.deepEqual(f.service.status(), current);
  assert.equal(handbacks, 1);
  for (const conflict of [
    {...handback, epoch: 'old'},
    {...handback, arguments: {...handback.arguments, account: 'A'}},
    {...handback, arguments: {...handback.arguments, ticket: 'other'}},
  ]) assert.equal((await f.service.dispatch(conflict)).error.code, 'request_conflict');
  const otherProject = 'proj_' + 'b'.repeat(32);
  assert.equal((await f.service.dispatch({...handback, project_id: otherProject, run_id: `${otherProject}/manual`})).error.code, 'project_mismatch');
  assert.deepEqual(f.service.status(), current);
  assert((await f.call(next, 'still-current', {}, 'i002')).ok);
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.equal(f.service.status().epoch, next.epoch);
});

test('an expired or handed-back preparation ticket cannot claim again', async () => {
  const timers = fakeTimers(), f = fixture(timers);
  const command = preparation('ticket', 'A', {expires_at: timers.now() / 1000 + 1});
  const prepared = (await f.service.dispatch(command)).result;
  const handback = {...command, operation: 'handback', request_id: 'return-ticket', epoch: prepared.epoch,
    arguments: {account: 'A', ticket: 'ticket'}};
  assert((await f.service.dispatch(handback)).ok);
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.equal(f.service.lease, null);
  timers.advance(1001);
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  const expired = preparation('already-expired', 'A', {expires_at: timers.now() / 1000 - 1});
  assert.equal((await f.service.dispatch(expired)).error.code, 'stale_epoch');
  assert.equal(f.service.lease, null);
  assert.equal(f.state.created, 1);
});

test('preparation replay checks wall-clock expiry even before the takeover timer runs', async () => {
  let now = 1_700_000_000_000;
  const f = fixture({now: () => now, setTimer: () => ({unref() {}}), clearTimer() {}});
  const command = preparation('ticket', 'A', {expires_at: now / 1000 + 1});
  assert((await f.service.dispatch(command)).ok);
  now += 1001;
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.equal(f.service.status().human_ticket, 'ticket'); // No new claim or navigation.
  assert.equal(f.state.created, 1);
});

test('control receipts are capacity bounded, expire after settlement, and do not revive old tickets', async () => {
  let now = 1_700_000_000_000;
  const f = fixture({now: () => now, maxControlReceipts: 2, controlReceiptTtlMs: 1000});
  const command = preparation('ticket');
  const prepared = (await f.service.dispatch(command)).result;
  const handback = {...command, operation: 'handback', request_id: 'return-ticket', epoch: prepared.epoch};
  assert((await f.service.dispatch(handback)).ok);
  assert.equal(f.service.controlReceipts.size, 2);
  assert.equal((await f.service.dispatch(preparation('next'))).error.code, 'request_limit');
  assert.equal(f.service.lease, null);
  now += 1001;
  assert((await f.service.dispatch(preparation('next'))).ok);
  const next = f.service.status();
  assert.equal((await f.service.dispatch(handback)).error.code, 'not_holder');
  assert.deepEqual(f.service.status(), next);
  assert.equal((await f.service.dispatch(command)).ok, false);
  assert.deepEqual(f.service.status(), next);
});

test('unknown preparation retains its pending receipt until the underlying work and release settle', async () => {
  let now = 1_700_000_000_000;
  const f = fixture({now: () => now, maxControlReceipts: 2, controlReceiptTtlMs: 1000,
    actionTimeoutMs: 10, drainTimeoutMs: 10});
  const gate = deferred(); let takeovers = 0;
  f.backend.takeover = async () => { takeovers++; await gate.promise; };
  const command = preparation('ticket');
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  now += 1001;
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  assert.equal((await f.service.dispatch(preparation('next'))).error.code, 'request_limit');
  assert.equal(takeovers, 1);
  gate.resolve(); await f.service.tail; await turn();
  assert.equal(f.service.lease, null);
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  now += 1001;
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.equal(f.service.lease, null);
  assert.equal(takeovers, 1);
});

test('an old preparation cannot recover or release a different standalone lease after receipt expiry', async () => {
  let now = 1_700_000_000_000;
  const f = fixture({now: () => now, controlReceiptTtlMs: 1000});
  const command = preparation('old-ticket');
  const prepared = (await f.service.dispatch(command)).result;
  assert((await f.service.dispatch({...command, operation: 'handback', request_id: 'return-old', epoch: prepared.epoch})).ok);
  now += 1001;
  assert((await f.service.dispatch(preparation('new-ticket'))).ok);
  f.service.lease.uncertain = true;
  const current = f.service.status();
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.deepEqual(f.service.status(), current);
  assert.equal(f.state.closed, 0);
});

test('control receipt admission reserves handback capacity and rejected requests cannot consume it', async () => {
  const f = fixture({maxControlReceipts: 4});
  const previous = preparation('previous');
  const previousEpoch = (await f.service.dispatch(previous)).result.epoch;
  assert((await f.service.dispatch({...previous, operation: 'handback', request_id: 'previous-back', epoch: previousEpoch})).ok);
  const current = preparation('current');
  const epoch = (await f.service.dispatch(current)).result.epoch;
  assert.equal(f.service.controlReceipts.size, 3);
  const status = f.service.status();
  for (let index = 0; index < 8; index++) {
    assert.equal((await f.service.dispatch(preparation(`busy-${index}`))).error.code, 'operator_preparing');
    assert.equal((await f.service.dispatch({...preparation(`invalid-${index}`), arguments: {account: 'A', ticket: 'wrong'}})).error.code, 'invalid_request');
    assert.equal((await f.service.dispatch({...current, operation: 'handback', request_id: `wrong-${index}`, epoch,
      arguments: {account: 'A', ticket: 'wrong'}})).error.code, 'human_control');
  }
  assert.equal(f.service.controlReceipts.size, 3);
  assert.deepEqual(f.service.status(), status);
  const gate = deferred();
  f.backend.handback = async () => { await gate.promise; };
  const handback = {...current, operation: 'handback', request_id: 'current-back', epoch};
  const first = f.service.dispatch(handback), retry = f.service.dispatch(handback);
  assert.equal(f.service.controlReceipts.size, 4);
  gate.resolve();
  assert((await first).ok);
  assert((await retry).ok);
  assert.equal(f.service.lease, null);
  const successor = await f.claim('i003');
  assert((await f.call(successor, 'healthy-successor', {}, 'i003')).ok);
});

test('a preparation is rejected before claiming if there is no room for its later handback', async () => {
  const f = fixture({maxControlReceipts: 1});
  assert.equal((await f.service.dispatch(preparation('ticket'))).error.code, 'request_limit');
  assert.equal(f.service.lease, null);
  assert.equal(f.service.controlReceipts.size, 0);
  assert.equal(f.state.created, 0);
});

test('a clean preparation failure stays unknown until a failed release can be confirmed', async () => {
  let now = 1_700_000_000_000;
  const f = fixture({now: () => now, controlReceiptTtlMs: 1000, drainTimeoutMs: 10});
  const gate = deferred(); let takeovers = 0, releases = 0;
  f.backend.takeover = async () => { takeovers++; throw new BrowserServiceError('backend_unavailable'); };
  f.backend.release = async () => {
    releases++;
    if (releases === 1) throw new BrowserServiceError('backend_unavailable');
    await gate.promise;
  };
  const command = preparation('ticket');
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  assert.equal(f.service.status().release_pending, true);
  await turn();
  assert.equal(releases, 2); // Only the settled control failure was retried.
  now += 1001;
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  assert.equal(releases, 2); // A still-running release is shared, never duplicated.
  gate.resolve(); await f.service.tail; await turn();
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.equal(f.service.lease, null);
  assert.equal(takeovers, 1);
});

test('a clean takeover rejection with a timed-out drain retains its preparation identity', async () => {
  let now = 1_700_000_000_000;
  const f = fixture({now: () => now, controlReceiptTtlMs: 1000, drainTimeoutMs: 10});
  const gate = deferred(); let releases = 0;
  f.backend.takeover = async () => { throw new BrowserServiceError('invalid_request'); };
  f.backend.release = async () => { releases++; await gate.promise; };
  const command = preparation('ticket');
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  now += 1001;
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  assert.equal(f.service.controlReceipts.size, 1);
  assert.equal(releases, 1);
  gate.resolve(); await f.service.tail; await turn();
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.equal(f.service.lease, null);
});

test('a clean preparation rejection is final only after release is confirmed', async () => {
  const f = fixture();
  f.backend.takeover = async () => { throw new BrowserServiceError('backend_unavailable'); };
  const command = preparation('ticket');
  assert.equal((await f.service.dispatch(command)).error.code, 'backend_unavailable');
  assert.equal(f.service.lease, null);
  assert.equal((await f.service.dispatch(command)).error.code, 'backend_unavailable');
  assert.equal(f.state.created, 1);
});

test('settled release failures retain the exact preparation receipt beyond both TTL and ticket expiry', async () => {
  let now = 1_700_000_000_000, canRelease = false, takeovers = 0;
  const f = fixture({now: () => now, maxControlReceipts: 2, controlReceiptTtlMs: 1000});
  f.backend.takeover = async () => { takeovers++; throw new BrowserServiceError('backend_unavailable'); };
  f.backend.release = async () => { if (!canRelease) throw new BrowserServiceError('backend_unavailable'); };
  const command = preparation('ticket', 'A', {expires_at: now / 1000 + 1});
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  await f.service.tail; await turn();
  assert.equal(f.service.status().release_pending, true);
  const lease = f.service.lease;
  now += 3_600_001;
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  await f.service.tail; await turn();
  assert.equal(f.service.controlReceipts.size, 1);
  assert.equal(f.service.lease, lease);
  assert.equal((await f.service.dispatch(preparation('another-ticket'))).error.code, 'request_limit');
  canRelease = true;
  assert.equal((await f.service.dispatch(command)).error.code, 'result_unknown');
  await f.service.tail; await turn();
  assert.equal(f.service.lease, null);
  assert.equal((await f.service.dispatch(command)).error.code, 'stale_epoch');
  assert.equal(takeovers, 1);
  assert(f.service.controlReceipts.size <= 2);
});

test('a normal lease can hand back after its ordinary request ledger fills', async () => {
  const f = fixture({maxRequests: 2}), lease = await f.claim();
  const send = (operation, request_id, extra = {}) => f.service.dispatch(base(operation, 'i001', {
    epoch: lease.epoch, request_id, arguments: {account: 'A', ticket: 'ticket', ...extra},
  }));
  assert((await send('takeover', 'ticket')).ok);
  assert((await send('human', 'type', {action: 'type', text: 'fixture'})).ok);
  assert.equal(f.service.lease.requests.size, 2);
  const handback = await send('handback', 'return-ticket');
  assert(handback.ok);
  assert.equal(handback.result.control, 'ai');
  assert.deepEqual(await send('handback', 'return-ticket'), handback);
  assert.equal((await send('handback', 'return-ticket', {ticket: 'wrong'})).error.code, 'request_conflict');
  assert.equal(f.service.lease.requests.size, 2);
  assert.equal(f.service.lease.handbacks.size, 1);
});

test('a normal lease can hand back after ordinary memo bytes reach their limit', async () => {
  const f = fixture({maxMemoBytes: 1}), lease = await f.claim();
  assert((await f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'take'}))).ok);
  const memoBytes = f.service.lease.memoBytes;
  assert(memoBytes >= 1);
  const command = base('handback', 'i001', {epoch: lease.epoch, request_id: 'return'});
  const response = await f.service.dispatch(command);
  assert(response.ok);
  assert.equal(response.result.control, 'ai');
  assert.equal(f.service.lease.memoBytes, memoBytes);
  assert.deepEqual(await f.service.dispatch(command), response);
});

test('handback fences a full input queue and drains only its already-running input', async () => {
  const f = fixture(), lease = await f.claim(), gate = deferred();
  let inputs = 0;
  f.backend.human = async () => { inputs++; await gate.promise; return {performed: true}; };
  const send = (operation, request_id, extra = {}) => f.service.dispatch(base(operation, 'i001', {
    epoch: lease.epoch, request_id, arguments: {account: 'A', ticket: 'ticket', ...extra},
  }));
  assert((await send('takeover', 'ticket')).ok);
  const inputsPending = Array.from({length: 8}, (_, index) => send('human', `input-${index}`, {action: 'type', text: 'fixture'}));
  await turn();
  assert.equal(f.service.lease.pending, 8);
  const handback = send('handback', 'return-ticket');
  assert.equal(f.service.status().control, 'handing_back');
  gate.resolve();
  const results = await Promise.all(inputsPending);
  assert(results[0].ok);
  assert(results.slice(1).every(response => response.error?.code === 'human_control'));
  assert((await handback).ok);
  assert.equal(inputs, 1);
  assert.equal(f.service.status().control, 'ai');
});

test('normal handback history is bounded and a saturated control ledger rejects the next takeover', async () => {
  const f = fixture({maxControlReceipts: 1}), lease = await f.claim();
  const send = (operation, request_id, ticket) => f.service.dispatch(base(operation, 'i001', {
    epoch: lease.epoch, request_id, arguments: {account: 'A', ticket},
  }));
  assert((await send('takeover', 'ticket', 'ticket')).ok);
  const response = await send('handback', 'return-ticket', 'ticket');
  assert(response.ok);
  for (let index = 0; index < 8; index++)
    assert.equal((await send('handback', `other-${index}`, 'ticket')).error.code, 'human_control');
  assert.equal(f.service.lease.handbacks.size, 1);
  assert.equal((await send('takeover', 'next-ticket', 'next-ticket')).error.code, 'request_limit');
  assert.equal(f.service.status().control, 'ai');
  assert.deepEqual(await send('handback', 'return-ticket', 'ticket'), response);
  assert((await f.call(lease, 'next-ai-action')).ok);
});

test('an independent observation can recover the failed account under the same epoch without replay', async () => {
  const entered = deferred(), drain = deferred(), closing = deferred(), closed = deferred();
  const sessions = [], actions = [];
  const f = fixture({actionTimeoutMs: 50, backendFactory: async ({account, session_id}) => {
    sessions.push([account, session_id]);
    return {
      async call(_, args) {
        actions.push(args.code);
        if (args.code === 'submit') { entered.resolve(); await drain.promise; }
        return {};
      },
      async observe() { return {url: 'about:blank', title: account}; },
      async close() { assert.equal(account, 'A'); closing.resolve(); await closed.promise; },
    };
  }});
  const lease = await f.claim();
  const accountB = (id, args) => f.service.dispatch(base('call', 'i001', {epoch: lease.epoch,
    request_id: id, arguments: {tool: 'browser', account: 'B', arguments: args}}));
  await accountB('openB', {code: 'open B'});
  const write = f.call(lease, 'write', {code: 'submit'});
  await entered.promise;
  const queued = f.call(lease, 'old', {code: 'queued mutation'});
  const original = await write;
  assert.equal(original.error.code, 'service_action_timeout');
  const recovery = f.call(lease, 'inspect', {observe: true});
  assert.equal(sessions.length, 2);
  drain.resolve();
  await closing.promise;
  assert.equal(sessions.length, 2);
  assert.equal((await recovery).error.code, 'service_recovery_pending');
  assert.equal((await queued).ok, false);
  closed.resolve(); await f.service.tail;
  const observed = await f.call(lease, 'inspect-after-close', {observe: true});
  assert.deepEqual(observed.result, {url: 'about:blank', title: 'A', session_replaced: true});
  assert.deepEqual(sessions.map(([account]) => account), ['B', 'A', 'A']);
  assert.notEqual(sessions[1][1], sessions[2][1]);
  assert.deepEqual(await f.call(lease, 'write', {code: 'submit'}), original);
  assert.equal((await f.call(lease, 'write', {observe: true})).error.code, 'request_conflict');
  assert.equal((await f.call(lease, 'late', {code: 'submit'})).error.code, 'service_observation_required');
  assert.equal((await f.call(lease, 'smuggle', {observe: true, code: 'submit'})).error.code, 'invalid_request');
  assert.deepEqual((await accountB('inspectB', {observe: true})).result, {url: 'about:blank', title: 'B', session_replaced: false});
  assert.equal(sessions.length, 3);
  assert.deepEqual(actions, ['open B', 'submit']);
});

test('recovery is allowed with a full ledger but cannot use a backend whose close failed', async () => {
  const logs = [], observations = [];
  let closeAttempts = 0, created = 0;
  const f = fixture({maxRequests: 1, log: event => logs.push(event), backendFactory: async () => {
    const n = ++created;
    return {
      async call() {
        throw Object.assign(new BrowserServiceError('sdk_snippet_timeout'), {
          sdk_phase: 'tool_run', sdk_timeout_ms: 30_000, raw: 'private action/credentials',
        });
      },
      async close() { if (++closeAttempts === 1) throw new Error('private close details'); },
      async observe() { observations.push(n); return {url: 'about:blank', title: ''}; },
    };
  }});
  const lease = await f.claim();
  const original = await f.call(lease, 'submit');
  assert.equal(original.error.code, 'sdk_snippet_timeout');
  const failed = logs.find(e => e.request_id === 'submit' && e.phase === 'settled');
  assert.equal(failed.sdk_phase, 'tool_run');
  assert.equal(failed.sdk_timeout_ms, 30000);
  assert.equal((await f.call(lease, 'inspect', {observe: true})).error.code, 'service_recovery_pending');
  assert.equal(created, 1);
  assert.deepEqual(observations, []);
  assert.equal((await f.call(lease, 'another-inspection', {observe: true})).result.session_replaced, true);
  assert.deepEqual(await f.call(lease, 'submit'), original);
  assert.deepEqual(observations, [2]);
  assert(!JSON.stringify([original, logs]).includes('private'));
});

test('a fixed probe queued before an SDK failure observes the recovered session', async () => {
  const entered = deferred(), fail = deferred(), events = [];
  let generation = 0;
  const f = fixture({backendFactory: async () => {
    const n = ++generation;
    return {
      async call() { events.push(['action', n]); entered.resolve(); await fail.promise; throw new BrowserServiceError('sdk_snippet_timeout'); },
      async close() { events.push(['close', n]); },
      async observe() { events.push(['observe', n]); return {url: 'about:blank', title: ''}; },
    };
  }});
  const lease = await f.claim();
  const action = f.call(lease, 'action');
  await entered.promise;
  const probe = f.call(lease, 'probe', {observe: true});
  fail.resolve();
  assert.equal((await action).error.code, 'sdk_snippet_timeout');
  assert.equal((await probe).result.session_replaced, true);
  assert.deepEqual(events, [['action', 1], ['close', 1], ['observe', 2]]);
});

test('a probe expiring behind a pending action never starts after drain', async () => {
  const f = fixture({actionTimeoutMs: 15}), lease = await f.claim(), entered = deferred(), drain = deferred();
  f.backend.call = async () => { entered.resolve(); await drain.promise; return {}; };
  f.backend.observe = () => assert.fail('expired probe was dispatched');
  const action = f.call(lease, 'action');
  await entered.promise;
  const probe = f.call(lease, 'probe', {observe: true});
  assert.equal((await action).error.code, 'service_action_timeout');
  assert.equal((await probe).error.code, 'service_recovery_pending');
  drain.resolve(); await f.service.tail;
  assert.equal(f.state.closed, 0);
  assert.equal(f.state.created, 1);
});

test('AI observation waiters cannot receive a view after takeover or join from a stale epoch', async () => {
  const f = fixture(), lease = await f.claim(), entered = deferred(), drain = deferred();
  let reads = 0;
  f.backend.observe = async () => { reads++; entered.resolve(); await drain.promise; return {title: 'old view'}; };
  const read = f.call(lease, 'observe-1', {observe: true});
  await entered.promise;
  const same = f.call(lease, 'observe-2', {observe: true});
  assert.equal((await f.call({epoch: 'stale'}, 'observe-3', {observe: true})).error.code, 'stale_epoch');
  const takeover = f.service.dispatch(base('takeover', 'i001', {epoch: lease.epoch, request_id: 'ticket'}));
  assert.equal((await f.call(lease, 'observe-4', {observe: true})).error.code, 'human_control');
  drain.resolve();
  assert.equal((await read).error.code, 'human_control');
  assert.equal((await same).error.code, 'human_control');
  assert.equal((await takeover).ok, true);
  assert.equal(reads, 1);
});

test('an undeliverable native receipt fences further writes but preserves the page for inspection', async () => {
  for (const result of ['x'.repeat(MAX_RESPONSE_BYTES), {nonJSON: 1n}]) {
    const f = fixture(), lease = await f.claim();
    let effects = 0;
    f.backend.call = async () => { effects++; return result; };
    f.backend.observe = async () => ({url: 'https://fixture.invalid/done', title: 'saved'});
    const tooLargeRequest = await f.call(lease, 'oversized-input', {code: 'x'.repeat(MAX_COMMAND_BYTES)});
    assert.equal(tooLargeRequest.error.code, 'message_too_large');
    assert.equal(f.service.status().uncertain, false);
    assert.equal(effects, 0);
    const receipt = await f.call(lease, 'submit');
    assert.equal(receipt.error.code, 'action_receipt_unavailable');
    assert.equal((await f.call(lease, 'inspect', {observe: true})).result.session_replaced, false);
    assert.deepEqual(await f.call(lease, 'submit'), receipt);
    assert.equal((await f.call(lease, 'regenerated-id')).error.code, 'service_observation_required');
    assert.equal(effects, 1);
    assert.equal(f.state.closed, 0);
  }
});

test('independent operator accounts have separate control lanes and retain project fences', async () => {
  const f = fixture();
  const prepare = account => ({...base('prepare', 'login-' + account), request_id: 'ticket-' + account,
    arguments: {independent: true, account, ticket: 'ticket-' + account}});
  const a = await f.service.dispatch(prepare('A'));
  const b = await f.service.dispatch(prepare('B'));
  assert.equal(a.ok, true); assert.equal(b.ok, true);
  assert.notEqual(a.result.epoch, b.result.epoch);
  const close = async (account, receipt) => f.service.dispatch({...base('handback', 'login-' + account),
    epoch: receipt.result.epoch, request_id: 'done-' + account, arguments: {account, ticket: 'ticket-' + account}});
  assert.equal((await close('A', a)).ok, true);
  assert.equal(f.service.lane('B').status().human, true);
  assert.equal((await close('B', b)).ok, true);
  assert.equal((await f.claim()).epoch !== undefined, true);
  await f.service.close();
});

test('legacy recovery after an independent login resets the actual account backend', async () => {
  let created=0, closed=0;
  const f=fixture({backendFactory:async ()=>{
    const number=++created;
    return {takeover:async()=>{},handback:async()=>{},close:async()=>{closed++;},
      call:async()=>{throw new BrowserServiceError('sdk_generation_lost');},
      observe:async()=>({url:'about:blank',title:String(number)})};
  }});
  const prep=await f.service.dispatch(preparation('lane-a','A',{independent:true}));
  assert.equal(prep.ok,true);
  assert.equal((await f.service.dispatch(base('handback','manual-lane-a',{epoch:prep.result.epoch,request_id:'done',arguments:{account:'A',ticket:'lane-a'}}))).ok,true);
  const lease=await f.claim();
  assert.equal((await f.call(lease,'fails')).ok,false);
  const observed=await f.call(lease,'probe',{observe:true});
  assert.equal(observed.ok,true); assert.equal(observed.result.session_replaced,true);
  assert.equal(created,2); assert.equal(closed,1);
  await f.service.close();
});

test('parent close propagates a child close failure and retries until confirmed', async () => {
  let refuse=true, closes=0;
  const f=fixture();
  f.service.lane('A').backends.set('A',Promise.resolve({close:async()=>{closes++;if(refuse)throw Error('not closed');}}));
  assert.equal((await f.service.close()).ok,false);
  refuse=false;
  assert.equal((await f.service.close()).ok,true);
  assert.equal(closes,2);
});

test('parent cannot acknowledge a child that is still draining after its deadline', async () => {
  const drain=deferred();let closes=0;
  const f=fixture({drainTimeoutMs:10});
  f.service.lane('B').backends.set('B',Promise.resolve({close:async()=>{closes++;await drain.promise;}}));
  assert.equal((await f.service.close()).ok,false);
  assert.equal((await f.service.close()).ok,false);
  assert.equal(closes,1);
  drain.resolve(); await turn();
  assert.equal((await f.service.close()).ok,true);
});

async function identityRoot(t, service) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'service-lanes-'));
  service.identities.env = {CYBER_AGENT_BROWSER_STATE_ROOT: root};
  t.after(() => fs.rm(root, {recursive: true, force: true}));
}
test('independent account Runs beyond the former 16384 cap neither exhaust the browser service nor leak routes', async t => {
  const f = fixture({controlReceiptTtlMs: 0}); await identityRoot(t, f.service);
  const total = 16500;
  for (let i = 0; i < total; i++) {
    const account = i % 2 ? 'B' : 'A', id = 'run' + i, ticket = 'ticket-' + id;
    const step = 'lane-' + id;
    const prepared = await f.service.dispatch(base('prepare', step, {request_id: ticket, arguments: {independent: true, account, ticket}}));
    assert.equal(prepared.ok, true, `prepare ${i}: ${JSON.stringify(prepared)}`);
    if (i === total - 1) assert.equal(f.service.laneRuns.size, 1);
    assert.equal((await f.service.dispatch(base('handback', step, {epoch: prepared.result.epoch, request_id: 'done-' + id, arguments: {account, ticket}}))).ok, true);
    assert.equal((await f.service.dispatch(base('release', step))).ok, true);
  }
  assert.equal(f.service.laneRuns.size, 0);
  assert.equal((await f.service.dispatch(preparation('after', 'A', {independent: true}))).ok, true);
  await f.service.close();
  assert.equal(f.service.laneRuns.size, 0);
});

test('a lane Run keeps its route until the lane lease is released, whichever release arrives first', async t => {
  const f = fixture(); await identityRoot(t, f.service);
  const step = 'lane-route';
  const prepared = await f.service.dispatch(base('prepare', step, {request_id: 't', arguments: {independent: true, account: 'A', ticket: 't'}}));
  assert.equal(prepared.ok, true);
  // identity_release alone must not orphan the lane lease.
  assert.equal((await f.service.dispatch(base('identity_release', step))).ok, true);
  assert.equal(f.service.laneRuns.size, 1);
  assert.equal(f.service.lane('A').lease !== null, true);
  assert.equal((await f.service.dispatch(base('release', step, {epoch: prepared.result.epoch}))).ok, true);
  assert.equal(f.service.laneRuns.size, 0);
  assert.equal(f.service.lane('A').lease, null);
  // The lane still fences a replayed claim for the released attempt.
  assert.equal((await f.service.dispatch(base('prepare', step, {request_id: 't2', arguments: {independent: true, account: 'A', ticket: 't2'}}))).error.code, 'stale_epoch');
  await f.service.close();
});

test('independent operator human input contains no internal routing flags', async () => {
  const f = fixture();
  const inputs = [];
  f.backend.human = async args => {
    if (args.action !== 'screenshot') humanCode(args);
    inputs.push(args);
    return args.action === 'screenshot' ? {image: 'fixture', mimeType: 'image/png'} : {performed: true};
  };
  try {
    for (const account of ['A', 'B']) {
      const ticket = 'human-' + account;
      const prepared = await f.service.dispatch(preparation(ticket, account, {independent: true}));
      assert.equal(prepared.ok, true);
      for (const action of [{action: 'screenshot'}, {action: 'type', text: 'fixture'}]) {
        const reply = await f.service.dispatch({...preparation(ticket, account), operation: 'human',
          epoch: prepared.result.epoch, request_id: ticket + action.action,
          arguments: {...action, account, ticket}});
        assert.equal(reply.ok, true, JSON.stringify(reply));
      }
      assert.equal((await f.service.dispatch({...preparation(ticket, account), operation: 'handback',
        epoch: prepared.result.epoch, request_id: ticket + '-done', arguments: {account, ticket}})).ok, true);
    }
    assert.deepEqual(inputs, [
      {action: 'screenshot'}, {action: 'type', text: 'fixture'},
      {action: 'screenshot'}, {action: 'type', text: 'fixture'},
    ]);
  } finally { await f.service.close(); }
});
