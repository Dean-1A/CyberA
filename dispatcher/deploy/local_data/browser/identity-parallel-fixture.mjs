// One browser Step holding the project lease runs alongside two Steps that only
// use browser_session gateway grants; A and B never mix. live_open waits for the project lease.
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {serveBrowserService} from './browser-service-server.mjs';
import {requestBrowserService} from './browser-service-client.mjs';
import {BrowserService} from './browser-service-core.mjs';
import {createBetterWrightBackend} from './browser-service-backend.mjs';
assert.equal(process.env.CYBER_AGENT_BROWSER_FIXTURE, '1');
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'identity-parallel-'));
const project = 'proj_' + '9'.repeat(32);
const browserRun = {project_id: project, run_id: project + '/g001/execute/browser', attempt: 1};
const httpRuns = ['http-1', 'http-2'].map(name => ({project_id: project, run_id: project + '/g001/execute/' + name, attempt: 1}));
const env = {CYBER_AGENT_BROWSER_STATE_ROOT: root, CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX: 'disabled'};
const sessions = new Map(); let sequence = 0;
const intervals = []; // {tag, user, start, end} per slow request, server side
const site = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const user = sessions.get(req.headers.cookie?.match(/sid=([^;]+)/)?.[1]);
  res.setHeader('Content-Type', 'application/json');
  if (url.pathname === '/login') {
    const account = url.searchParams.get('user'), sid = account + '-' + (++sequence);
    sessions.set(sid, account);
    res.setHeader('Set-Cookie', `sid=${sid}; Path=/; HttpOnly; SameSite=Lax`);
    res.end(JSON.stringify({user: account})); return;
  }
  if (!user) { res.writeHead(401).end(JSON.stringify({error: 'anonymous'})); return; }
  if (url.pathname === '/me') { res.end(JSON.stringify({user})); return; }
  if (url.pathname.startsWith('/slow/')) {
    const objectOwner = url.pathname.split('/').at(-1), start = Date.now();
    await new Promise(resolve => setTimeout(resolve, 400));
    intervals.push({tag: url.searchParams.get('tag'), user, start, end: Date.now()});
    res.writeHead(user === objectOwner ? 200 : 403).end(JSON.stringify({user, objectOwner})); return;
  }
  res.writeHead(404).end();
});
await new Promise(resolve => site.listen(0, '127.0.0.1', resolve));
const origin = 'http://127.0.0.1:' + site.address().port;
let recorded = 0;
const proxy = http.createServer((req, res) => {
  recorded++;
  const forwarded = http.request(new URL(req.url), {method: req.method, headers: req.headers}, response => {
    res.writeHead(response.statusCode, response.headers); response.pipe(res);
  });
  forwarded.on('error', () => res.destroy()); req.pipe(forwarded);
});
proxy.on('connect', (req, socket, head) => {
  const [host, port] = req.url.split(':'); recorded++;
  const upstream = net.connect(Number(port), host, () => { socket.write('HTTP/1.1 200 Connection Established\r\n\r\n'); if (head.length) upstream.write(head); socket.pipe(upstream); upstream.pipe(socket); });
  upstream.on('error', () => socket.destroy()); socket.on('error', () => upstream.destroy());
});
await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
env.HTTPS_PROXY = 'http://127.0.0.1:' + proxy.address().port;
const service = new BrowserService({backendFactory: info => createBetterWrightBackend(info, env), log() {}});
service.identities.env = env;
const socketPath = path.join(root, 'browser-service.sock');
const ipcServer = await serveBrowserService({service, socketPath});
const ipc = (run, args) => requestBrowserService({...run, ...args}, {socketPath});
const policy = {site: origin, accounts: ['A', 'B']};
const ok = receipt => { assert.equal(receipt.ok, true, JSON.stringify(receipt)); return receipt.result; };
const identity = (run, args) => ipc(run, {operation: 'identity', request_id: randomUUID(), arguments: {policy, site: origin, ...args}});
const gatewayRun = {project_id: project, run_id: project + '/gateway/identity', attempt: 1};
// A non-browser Step's request: a grant, the gateway's credential lookup, then the request.
async function viaGateway(run, ref, url) {
  const grant = await identity(run, {action: 'gateway_grant', ...ref});
  if (!grant.ok) return grant;
  const creds = await ipc(gatewayRun, {operation: 'identity_inject', arguments: {token: grant.result.value, url}});
  if (!creds.ok) return creds;
  const response = await fetch(url, {headers: {Cookie: creds.result.cookie}});
  return {ok: true, result: {status: response.status, body: await response.text(), identity: grant.result.identity}};
}
let epoch;
const browser = async (account, code) => {
  const result = ok(await ipc(browserRun, {operation: 'call', epoch, request_id: randomUUID(), arguments: {account, tool: 'browser', arguments: {code}}}));
  assert.notEqual(result.isError, true, JSON.stringify(result)); return result;
};
// Only the operator publishes an identity: takeover, publish_identity, handback.
async function publish(account, run = browserRun, lease = epoch) {
  const ticket = randomUUID();
  ok(await ipc(run, {operation: 'takeover', epoch: lease, request_id: ticket, arguments: {account, ticket, expires_at: Date.now() / 1000 + 120}}));
  const snapshot = ok(await ipc(run, {operation: 'human', epoch: lease, request_id: randomUUID(), arguments: {account, ticket, action: 'publish_identity', text: JSON.stringify({url: origin + '/me', pointer: '/user', expected: account})}}));
  ok(await ipc(run, {operation: 'handback', epoch: lease, request_id: randomUUID(), arguments: {account, ticket}}));
  return {site: snapshot.site, account: snapshot.account, version: snapshot.version};
}
const overlaps = (a, b) => a.start < b.end && b.start < a.end;
try {
  epoch = ok(await ipc(browserRun, {operation: 'claim'})).epoch;
  for (const account of ['A', 'B']) await browser(account, `await page.goto(${JSON.stringify(origin + '/login?user=')} + ${JSON.stringify(account)}); return {ready:true};`);
  const refs = {A: await publish('A'), B: await publish('B')};
  // The browser Step keeps working on its own page while both non-browser Steps send requests.
  const browserWork = browser('A', `return await page.evaluate(async () => (await fetch('/slow/A?tag=browser')).status);`);
  const httpWork = httpRuns.flatMap((run, index) => ['A', 'B'].flatMap(account => ['A', 'B'].map(objectOwner =>
    viaGateway(run, refs[account], `${origin}/slow/${objectOwner}?tag=${run.run_id.split('/').at(-1)}-${account}`)
      .then(receipt => ({index, account, objectOwner, result: ok(receipt)})))));
  const [, replies] = await Promise.all([browserWork, Promise.all(httpWork)]);
  for (const {account, objectOwner, result} of replies) {
    assert.equal(JSON.parse(result.body).user, account, 'identity must not cross accounts');
    assert.equal(result.status, account === objectOwner ? 200 : 403);
    assert.equal(result.identity.version, refs[account].version);
  }
  const of = predicate => intervals.filter(predicate);
  const browserSpan = of(item => item.tag === 'browser')[0];
  assert.ok(browserSpan, 'browser Step reached the site');
  assert.ok(of(item => item.tag !== 'browser').some(item => overlaps(item, browserSpan)), 'non-browser Steps ran during the browser Step');
  const first = of(item => item.tag?.startsWith('http-1')), second = of(item => item.tag?.startsWith('http-2'));
  assert.ok(first.some(a => second.some(b => overlaps(a, b))), 'the two non-browser Steps ran in parallel');
  for (const account of ['A', 'B']) {
    const mine = of(item => item.tag !== 'browser' && item.tag.endsWith('-' + account));
    assert.equal(mine.length, 4);
    assert.ok(mine.every(item => item.user === account));
  }
  // live_open needs the account page: busy while the browser Step holds the project lease.
  assert.equal((await identity(httpRuns[0], {action: 'live_open', ...refs.A})).error.code, 'browser_busy');
  ok(await ipc(browserRun, {operation: 'release', epoch}));
  const live = ok(await identity(httpRuns[0], {action: 'live_open', ...refs.A}));
  const page = ok(await identity(httpRuns[0], {action: 'call', experiment: live.experiment, code: `return await page.evaluate(async () => (await (await fetch('/me')).json()).user);`}));
  assert.equal(JSON.parse(page.content.find(item => item.type === 'text').text).result, 'A');
  // B stays usable through the gateway while A is live; a new browser Step waits.
  assert.equal(ok(await viaGateway(httpRuns[1], refs.B, origin + '/me')).status, 200);
  const nextBrowser = {...browserRun, run_id: project + '/g001/execute/browser-2'};
  assert.equal((await ipc(nextBrowser, {operation: 'claim'})).error.code, 'operator_preparing');
  ok(await identity(httpRuns[0], {action: 'close', experiment: live.experiment}));
  assert.equal(service.lane('A').lease, null, 'close releases the account lease');
  const nextEpoch = ok(await ipc(nextBrowser, {operation: 'claim'})).epoch;
  // Session revoked: the grant fails closed. The agent cannot republish an identity; the
  // browser Step logs A in again and the operator publishes a new version. B is
  // untouched throughout.
  sessions.forEach((user, sid) => { if (user === 'A') sessions.delete(sid); });
  assert.equal((await viaGateway(httpRuns[0], refs.A, origin + '/me')).error.code, 'identity_unverified');
  const nextCall = args => ipc(nextBrowser, {operation: 'call', epoch: nextEpoch, request_id: randomUUID(), arguments: {account: 'A', tool: 'browser', arguments: args}});
  assert.equal((await nextCall({republish_identity: {site: origin}})).error.code, 'invalid_request', 'agents no longer republish identities');
  ok(await nextCall({code: `await page.goto(${JSON.stringify(origin + '/login?user=A')}); return {ready:true};`}));
  const republished = await publish('A', nextBrowser, nextEpoch);
  assert.notEqual(republished.version, refs.A.version);
  assert.equal((await viaGateway(httpRuns[0], refs.A, origin + '/me')).error.code, 'identity_stale');
  const fresh = {site: origin, account: 'A', version: republished.version};
  assert.equal(JSON.parse(ok(await viaGateway(httpRuns[0], fresh, origin + '/me')).body).user, 'A');
  assert.equal(JSON.parse(ok(await viaGateway(httpRuns[1], refs.B, origin + '/me')).body).user, 'B');
  ok(await ipc(nextBrowser, {operation: 'release', epoch: nextEpoch}));
  // Gateway injection: the grant carries no credential; only the trusted lookup returns one.
  const grant = ok(await identity(httpRuns[0], {action: 'gateway_grant', ...fresh}));
  assert.equal(grant.header, 'X-CyberAgent-Identity');
  assert.equal(JSON.stringify(grant).includes('sid='), false);
  const injected = ok(await ipc(gatewayRun, {operation: 'identity_inject', arguments: {token: grant.value, url: origin + '/me'}}));
  assert.equal(injected.run_id, httpRuns[0].run_id);
  const viaCookie = await fetch(origin + '/me', {headers: {Cookie: injected.cookie}});
  assert.equal((await viaCookie.json()).user, 'A');
  ok(await ipc(httpRuns[0], {operation: 'identity_release'}));
  assert.equal((await ipc(gatewayRun, {operation: 'identity_inject', arguments: {token: grant.value, url: origin + '/me'}})).error.code, 'not_holder');
  ok(await ipc(httpRuns[1], {operation: 'identity_release'}));
  assert.ok(recorded > 4, 'browser pages and browser service baseline checks traverse the recording proxy');
  console.log(JSON.stringify({result: 'PASS', recordedProxyConnections: recorded, slowRequests: intervals.length,
    cases: ['browser lease + two browser_session Steps in parallel', 'A/B isolation with cross-object 403 through gateway grants',
      'live_open busy under project lease', 'live_open after release', 'close releases account lease', 'revoked A operator re-publish keeps B', 'gateway grant to trusted cookie lookup, revoked on release']}));
} finally {
  await service.close();
  await ipcServer.close();
  await new Promise(resolve => proxy.close(resolve));
  await new Promise(resolve => site.close(resolve));
  await fs.rm(root, {recursive: true, force: true});
}
