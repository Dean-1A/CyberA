// Run via tests/docker/managed_browser_recovery.sh with an existing local Worker image.
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {makeManagedBrowser} from './extension.mjs';
import {BrowserService} from './browser-service-core.mjs';
import {createBetterWrightBackend} from './browser-service-backend.mjs';
import {requestBrowserService} from './browser-service-client.mjs';
import {serveBrowserService} from './browser-service-server.mjs';

assert.equal(process.env.CYBER_AGENT_BROWSER_FIXTURE, '1', 'Run in an explicitly opted-in disposable container');
const sdkEntry = import.meta.resolve('betterwright');
const sdk = JSON.parse(await fs.readFile(new URL('../../package.json', sdkEntry), 'utf8'));
const manifest = JSON.parse(await fs.readFile(new URL('./package.json', import.meta.url), 'utf8'));
assert.equal(sdk.version, manifest.dependencies.betterwright, 'Loaded SDK must match the selected package manifest');
console.log(JSON.stringify({sdkVersion: sdk.version, sdkEntry}));
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'managed-recovery-'));
const socketPath = path.join(root, 'browser-service.sock');
const project = 'proj_' + randomUUID().replaceAll('-', '');
const runId = project + '/g001/execute/i001';
const baseline = process.argv.includes('--baseline');
const identity = {project_id: project, run_id: runId, attempt: 1};
const grants = new Map();
let failureEvent;
const service = new BrowserService({
  backendFactory: info => createBetterWrightBackend(info, {
    CYBER_AGENT_BROWSER_STATE_ROOT: path.join(root, 'profiles'), CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX: 'disabled',
  }),
  log(event) {
    if (event.phase === 'settled' && event.code) {
      failureEvent = event;
      console.error(JSON.stringify(event));
    }
  },
});
const server = await serveBrowserService({service, socketPath});
const ipc = (command, grant = identity) => requestBrowserService({...command, ...grant}, {socketPath});
let mutations = 0;
let slowNavigations = 0;
// Combine the local page and the test worker gateway on loopback. The latter only adds
// the fixture's identity and relays to the production Unix client/server.
const site = http.createServer(async (req, res) => {
  const grant = grants.get(req.headers.authorization);
  if (req.url === '/worker/browser' && req.method === 'POST' && grant) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const response = await ipc(JSON.parse(Buffer.concat(chunks)), grant);
    // The FastAPI relay returns only the browser service error code via DispatcherConflict.
    const body = response.ok ? response : {detail: response.error.code};
    res.writeHead(response.ok ? 200 : 409, {'Content-Type': 'application/json'}).end(JSON.stringify(body));
  } else if (req.url === '/counter' && req.method === 'POST') {
    mutations++;
    res.writeHead(204).end();
  } else if (req.url === '/slow-navigation') {
    // No final chunk: Chromium cannot reach DOMContentLoaded before the SDK budget.
    slowNavigations++;
    res.writeHead(200, {'Content-Type': 'text/html'});
    res.write('<!doctype html><title>Controlled slow navigation</title><body>');
  } else if (req.url === '/fixture') {
    res.writeHead(200, {'Content-Type': 'text/html'}).end('<title>Managed fixture</title><h1>fixture heading</h1>');
  } else {
    res.writeHead(404).end();
  }
});
await new Promise(resolve => site.listen(0, '127.0.0.1', resolve));
const origin = 'http://127.0.0.1:' + site.address().port;
async function executeBrowser(grant) {
  const claimed = await ipc({operation: 'claim'}, grant);
  assert.equal(claimed.ok, true, JSON.stringify(claimed.error));
  const {epoch} = claimed.result;
  const token = randomUUID();
  grants.set('Bearer ' + token, grant);
  const tools = new Map();
  await makeManagedBrowser({env: {
    AGENT_DISPATCHER_BROWSER_ACCESS: 'project', AGENT_DISPATCHER_RUN_ID: grant.run_id, AGENT_DISPATCHER_ATTEMPT: '1',
    AGENT_DISPATCHER_BROWSER_EPOCH: epoch, AGENT_DISPATCHER_WORKER_BASE_URL: origin + '/worker',
    AGENT_DISPATCHER_WORKER_TOKEN: token,
  }})({registerTool: tool => tools.set(tool.name, tool), on() {}});
  return {epoch, call: (id, args) => tools.get('browser').execute(id, args)};
}
try {
  const {epoch, call} = await executeBrowser(identity);
  const toolText = result => result.content.find(item => item.type === 'text').text;
  const successful = result => {
    assert.notEqual(result.isError, true, toolText(result).slice(0, 400));
    assert.equal(result.details?.ok, true);
    return JSON.parse(toolText(result)).result;
  };
  const visit = 'await page.goto(' + JSON.stringify(origin + '/fixture')
    + ', {waitUntil:"domcontentloaded"}); return await page.title();';
  assert.equal(successful(await call('navigate', {code: visit})), 'Managed fixture');
  assert.equal(successful(await call('read', {code: 'return await page.locator("h1").textContent();'})), 'fixture heading');

  if (!baseline) {
    const firstObservation = await call('first-observation', {observe: true});
    assert.notEqual(firstObservation.isError, true, toolText(firstObservation));
    assert.equal(firstObservation.details.url, origin + '/fixture');
    assert.equal(firstObservation.details.title, 'Managed fixture');
    assert.equal(firstObservation.details.session_replaced, false);
  }

  const unsupported = await call('unsupported', {code: 'page.on("response", () => {}); return 0;'});
  assert.equal(unsupported.isError === true, !baseline);
  if (baseline) assert.equal(unsupported.details.ok, false);
  assert.match(toolText(unsupported), /console and pageerror/);

  // A real mutation precedes a GET whose response never finishes. The explicit
  // navigation wait outlives the SDK snippet budget on both baseline and candidate.
  const action = {code: 'await page.evaluate(() => fetch("/counter", {method:"POST"})); await page.goto('
    + JSON.stringify(origin + '/slow-navigation') + ', {waitUntil:"domcontentloaded", timeout:120000});'};
  const started = Date.now();
  const timeout = await call('unfinished', action);
  const elapsedMs = Date.now() - started;
  assert.equal(timeout.isError, true);
  assert.equal(timeout.details.code, baseline ? 'result_unknown' : 'sdk_snippet_timeout', toolText(timeout));
  assert.equal(mutations, 1);
  assert.equal(slowNavigations, 1);

  assert.equal(failureEvent?.execution, 'started');
  assert.equal(failureEvent.code, timeout.details.code);
  if (!baseline) {
    assert.equal(failureEvent.sdk_phase, 'tool_run');
    assert.ok(failureEvent.sdk_timeout_ms > 0 && failureEvent.sdk_timeout_ms < 45000);
  }

  const fenced = await call('ordinary-code', {code: 'return page.url();'});
  assert.equal(fenced.isError, true);
  assert.equal(fenced.details.code, baseline ? 'result_unknown' : 'service_observation_required');
  let observedUrl;
  if (!baseline) {
    const observation = await call('new-observation', {observe: true});
    assert.notEqual(observation.isError, true, toolText(observation));
    assert.equal(observation.details.session_replaced, true);
    const {url, title} = observation.details;
    assert.equal(typeof title, 'string');
    assert.ok(url === 'about:blank' || url === origin + '/fixture', 'read the page in the recovered session');
    observedUrl = url;
  }
  // Even a regenerated tool-call ID cannot replay the action on the failed Execute.
  const freshId = await call('same-action-new-id', action);
  assert.equal(freshId.details.code, baseline ? 'result_unknown' : 'service_observation_required');
  // The same ID keeps its original receipt after recovery.
  assert.deepEqual(await call('unfinished', action), timeout);
  assert.equal(mutations, 1);
  assert.equal(slowNavigations, 1);

  assert.equal((await ipc({operation: 'release', epoch})).ok, true);
  const next = await executeBrowser({...identity, run_id: project + '/g001/execute/i002'});
  assert.notEqual(next.epoch, epoch);
  assert.equal(successful(await next.call('navigate-again', {code: visit})), 'Managed fixture');
  console.log(JSON.stringify({fixture: 'managed-browser-recovery', baseline, sdkVersion: sdk.version, result: 'PASS', elapsedMs,
    timeout: timeout.details.code, sdkPhase: failureEvent.sdk_phase, sdkTimeoutMs: failureEvent.sdk_timeout_ms,
    observedUrl, mutations, slowNavigations, newLeaseNavigated: true,
    unsupportedIsToolError: unsupported.isError === true}));
} finally {
  await service.close();
  await server.close();
  await new Promise(resolve => site.close(resolve));
}
