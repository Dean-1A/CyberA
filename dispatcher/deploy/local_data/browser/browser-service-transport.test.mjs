import assert from 'node:assert/strict';
import {test} from 'node:test';
import {Readable} from 'node:stream';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {BrowserService} from './browser-service-core.mjs';
import {readCommand, requestBrowserService} from './browser-service-client.mjs';
import {serveBrowserService, installShutdownHandlers} from './browser-service-server.mjs';
import {EventEmitter} from 'node:events';
import {setImmediate as turn} from 'node:timers/promises';

const project = 'proj_' + 'a'.repeat(32);
const command = operation => ({operation, project_id: project, run_id: `${project}/g001/execute/i001`, attempt: 1});

test('stdin accepts exactly one JSON object and enforces byte bounds', async () => {
  assert.deepEqual(await readCommand(Readable.from([JSON.stringify(command('claim')) + '\n'])), {...command('claim'), arguments: {}});
  await assert.rejects(readCommand(Readable.from(['{}\n{}'])), e => e.code === 'invalid_request');
  await assert.rejects(readCommand(Readable.from(['x'.repeat(200)]), {limit: 100}), e => e.code === 'message_too_large');
  await assert.rejects(readCommand(Readable.from([Buffer.from([0xff, 0xfe])])), e => e.code === 'invalid_request');
});

test('Unix IPC transmits one command and structured response, fake backend only', async t => {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'service-ipc-test-')));
  let locks = 0, unlocks = 0;
  const service = new BrowserService({backendFactory: async () => ({call: async () => ({content: [{type: 'text', text: 'fixture'}]}), close: async () => {}})});
  let server;
  try { server = await serveBrowserService({service, socketPath: path.join(dir, 'browser-service.sock'), acquireLock: async () => { locks++; return async () => { unlocks++; }; }}); }
  catch (error) {
    if (['EPERM', 'EACCES'].includes(error.code)) { t.skip('Unix socket creation denied by the file/process sandbox'); return; }
    throw error;
  }
  try {
    const claimed = await requestBrowserService(command('claim'), {socketPath: server.socketPath});
    assert.equal(claimed.ok, true);
    const call = {...command('call'), epoch: claimed.result.epoch, request_id: 'one', arguments: {tool: 'browser', arguments: {code: 'fixture'}}};
    const result = await requestBrowserService(call, {socketPath: server.socketPath});
    assert.equal(result.result.content[0].text, 'fixture');
    assert.equal((await fs.stat(server.socketPath)).mode & 0o777, 0o600);
    assert.equal((await requestBrowserService({...command('release'), epoch: claimed.result.epoch}, {socketPath: server.socketPath})).result.released, true);
  } finally { await service.close(); await server.close(); }
  assert.equal(locks, 1); assert.equal(unlocks, 1);
  // server.close validates socket inode/path before removing only its own socket.
  await assert.rejects(fs.stat(path.join(dir, 'browser-service.sock')), {code: 'ENOENT'});
});

test('server never deletes a file masquerading as a browser service socket', async () => {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'service-path-test-')));
  const target = path.join(dir, 'browser-service.sock');
  await fs.writeFile(target, 'keep fixture');
  await assert.rejects(serveBrowserService({service: {}, socketPath: target, acquireLock: async () => async () => {}}), /Unsafe existing/);
  assert.equal(await fs.readFile(target, 'utf8'), 'keep fixture');
});

test('SIGTERM fences, drains and closes backend before socket shutdown; SIGINT is idempotent', async () => {
  const events = [], signals = new EventEmitter();
  let unblock;
  const gate = new Promise(resolve => { unblock = resolve; });
  const service = new BrowserService({backendFactory: async () => ({
    async call() { events.push('action-start'); await gate; events.push('action-end'); return {}; },
    async close() { events.push('backend-close'); },
  })});
  const lease = (await service.dispatch(command('claim'))).result;
  const action = service.dispatch({...command('call'), epoch: lease.epoch, request_id: 'one', arguments: {tool: 'browser', arguments: {code: 'fixture'}}});
  await turn();
  const shutdown = installShutdownHandlers(service, {async close() { events.push('socket-close'); }}, {signals, exit: code => events.push(`exit-${code}`), log: () => {}, timeoutMs: 1000});
  signals.emit('SIGTERM'); signals.emit('SIGINT');
  assert.equal(service.status().release_pending, true);
  assert.equal((await service.dispatch({...command('call'), epoch: lease.epoch, request_id: 'two', arguments: {tool: 'browser', arguments: {code: 'fixture'}}})).error.code, 'service_closed');
  assert.deepEqual(events, ['action-start']);
  unblock(); await action; await shutdown();
  assert.deepEqual(events, ['action-start', 'action-end', 'backend-close', 'socket-close', 'exit-0']);
});

test('shutdown timeout reports failure, never pretends the backend drained', async () => {
  const signals = new EventEmitter(), exits = [], logs = [];
  const shutdown = installShutdownHandlers({close: () => new Promise(() => {})}, {close: async () => assert.fail('not drained')}, {signals, exit: code => exits.push(code), log: msg => logs.push(msg), timeoutMs: 5});
  signals.emit('SIGTERM'); await shutdown();
  assert.deepEqual(exits, [1]); assert.deepEqual(logs, ['browser_service_shutdown_incomplete']);
});

test('client reports a missing service without leaking filesystem exception details', async () => {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'service-absent-test-')));
  const result = await requestBrowserService(command('status'), {socketPath: path.join(dir, 'browser-service.sock')});
  assert.equal(result.error.code, 'transport_error');
  assert(!JSON.stringify(result).includes(dir));
});
