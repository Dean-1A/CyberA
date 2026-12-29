// Explicit opt-in only: run inside a disposable --network none Linux container.
// Uses a loopback fixture and invented identity; never production profiles/targets.
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {BrowserService} from './browser-service-core.mjs';
import {createBetterWrightBackend} from './browser-service-backend.mjs';

if (process.env.CYBER_AGENT_BROWSER_FIXTURE !== '1' || process.platform !== 'linux') {
  throw new Error('Fixture requires explicit opt-in in an isolated Linux test container');
}
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'project-browser-fixture-'));
const project = 'proj_' + randomBytes(16).toString('hex');
const server = http.createServer((req, res) => {
  const route = new URL(req.url, 'http://127.0.0.1').pathname;
  if (route === '/login') {
    res.writeHead(302, {'Set-Cookie': 'fixture_auth=fixture-only; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600', Location: '/home'});
    res.end(); return;
  }
  res.setHeader('Content-Type', 'text/html');
  if (route === '/popup') { res.end('<title>Fixture popup</title><h1>Login popup belongs to this page family</h1>'); return; }
  const authenticated = String(req.headers.cookie || '').includes('fixture_auth=fixture-only');
  if (authenticated) {
    res.end('<title>Fixture home</title><h1>fixture-user</h1><button onclick="window.open(\'/popup\',\'login-popup\')">Open popup</button>');
  } else {
    res.end('<title>Fixture login</title><form action="/login"><label>Name<input aria-label="Name"></label><button type="submit">Sign in</button></form>');
  }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}`;
const fixtureEnv = {...process.env, CYBER_AGENT_BROWSER_STATE_ROOT: root};
const service = new BrowserService({backendFactory: info => createBetterWrightBackend(info, fixtureEnv)});
const envelope = (operation, step, fields = {}) => ({operation, project_id: project, run_id: `${project}/g001/execute/${step}`, attempt: 1, ...fields});
let serial = 0;
// PNG IHDR width/height: human takeover must see the desktop viewport.
function assertDesktopViewport(image) {
  const pixels = Buffer.from(image, 'base64');
  assert.equal(pixels.readUInt32BE(16), 1440);
  assert.equal(pixels.readUInt32BE(20), 900);
}

async function invoke(operation, step, epoch, args = {}) {
  const result = await service.dispatch(envelope(operation, step, {epoch, request_id: `fixture-${++serial}`, arguments: args}));
  assert.equal(result.ok, true, result.error?.code);
  return result.result;
}
async function browser(step, epoch, code) {
  const result = await invoke('call', step, epoch, {tool: 'browser', arguments: {code}});
  assert.equal(result.details.ok, true, JSON.stringify({fixtureError: result.details.error, warnings: result.details.warnings}));
  return JSON.parse(result.content[0].text).result;
}
try {
  const first = await service.dispatch(envelope('claim', 'i001'));
  assert(first.ok); const a = first.result.epoch;
  await browser('i001', a, `await page.goto(${JSON.stringify(url)}); await page.getByLabel('Name').focus(); return await page.title();`);
  await invoke('takeover', 'i001', a);
  await invoke('human', 'i001', a, {action: 'type', text: 'fixture-user'});
  await invoke('human', 'i001', a, {action: 'press', text: 'Enter'});
  const screenshot = await invoke('human', 'i001', a, {action: 'screenshot'});
  assert.equal(screenshot.mimeType, 'image/png'); assert(screenshot.image.length > 100);
  assertDesktopViewport(screenshot.image);
  await invoke('handback', 'i001', a);
  assert.equal(await browser('i001', a, "return await page.locator('h1').textContent();"), 'fixture-user');
  await invoke('release', 'i001', a);
  const second = await service.dispatch(envelope('claim', 'i002'));
  assert(second.ok); const b = second.result.epoch;
  assert.notEqual(a, b); assert.equal(first.result.session_id, second.result.session_id);
  assert.equal(await browser('i002', b, "await page.reload(); return await page.locator('h1').textContent();"), 'fixture-user');
  await browser('i002', b, "await page.getByRole('button',{name:'Open popup'}).focus(); return 'focused';");
  await invoke('takeover', 'i002', b);
  await invoke('human', 'i002', b, {action: 'press', text: 'Enter'});
  assertDesktopViewport((await invoke('human', 'i002', b, {action: 'screenshot'})).image);
  await invoke('handback', 'i002', b);
  assert.equal(await browser('i002', b, 'return await page.title();'), 'Fixture popup');
  // Host-owned tabs stay under the browser service's lifetime control in SDK 2.9.1.
  // Keep the selected popup through expiry instead of asking AI to close it.
  await invoke('takeover', 'i002', b, {expires_at: Date.now() / 1000 + 1});
  await new Promise(resolve => setTimeout(resolve, 1300)); // intentional deadline test, not polling
  await service.tail;
  assert.equal(service.status().control, 'ai');
  assert.equal(await browser('i002', b, 'return await page.title();'), 'Fixture popup');
  await invoke('release', 'i002', b);
  console.log(JSON.stringify({fixture: 'project-service-same-page', result: 'PASS', crossRunIdentity: true, samePageTakeover: true, popupFamily: true, takeoverExpiryPreservesPage: true}));
} finally {
  await service.close();
  await new Promise(resolve => server.close(resolve));
  // Private test profile is left under its unique /tmp directory, removed only
  // when the disposable test container is removed by the caller.
}
