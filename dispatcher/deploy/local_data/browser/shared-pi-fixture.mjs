// Opt-in integration: two REAL Pi CLI processes, one REAL project browser service.
// Only the authenticated HTTP gateway is a fixture; no model or external target.
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawn, execFileSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {BrowserService} from './browser-service-core.mjs';
import {createBetterWrightBackend} from './browser-service-backend.mjs';
import {MAX_COMMAND_BYTES, decodeJSON, failure} from './browser-service-protocol.mjs';

if (process.platform !== 'linux' || process.env.CYBER_AGENT_BROWSER_FIXTURE !== '1') {
  throw new Error('Run only in an explicitly opted-in, disposable network-none Linux container');
}
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'project-browser-pi-fixture-'));
const project = 'proj_' + randomBytes(16).toString('hex');
const moduleDir = path.dirname(fileURLToPath(import.meta.url));
const serviceEnv = {...process.env, CYBER_AGENT_BROWSER_STATE_ROOT: path.join(root, 'browser-state')};
const baseEnv = {PATH: process.env.PATH, LANG: 'C.UTF-8', SHELL: '/bin/bash',
  PI_OFFLINE: '1', PI_TELEMETRY: '0', NODE_NO_WARNINGS: '1',
  HOME: path.join(root, 'version-home'), PI_CODING_AGENT_DIR: path.join(root, 'version-agent')};
await fs.mkdir(baseEnv.HOME, {mode: 0o700}); await fs.mkdir(baseEnv.PI_CODING_AGENT_DIR, {mode: 0o700});
const piVersion = execFileSync('pi', ['--version'], {encoding: 'utf8', cwd: root, env: baseEnv, timeout: 10000}).trim();
assert.equal(piVersion, '1.4.0', 'fixture verifies the deployed Pi version');
let backendCreated = 0, backendClosed = 0;
const service = new BrowserService({backendFactory: async identity => {
  backendCreated++;
  const backend = await createBetterWrightBackend(identity, serviceEnv);
  return {...backend, async close() { await backend.close(); backendClosed++; }};
}});
const site = http.createServer((req, res) => {
  const route = new URL(req.url, 'http://127.0.0.1').pathname;
  if (route === '/login') {
    res.writeHead(303, {'Set-Cookie': 'pi_fixture_auth=invented-session; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600', Location: '/account'});
    res.end(); return;
  }
  res.setHeader('Content-Type', 'text/html');
  res.end(String(req.headers.cookie || '').includes('pi_fixture_auth=invented-session')
    ? '<title>Pi fixture account</title><h1>fixture-user</h1>'
    : '<title>Pi fixture login</title><form action="/login" method="post"><label>Name<input name="name" aria-label="Name"></label><button>Sign in</button></form>');
});
const grants = new Map();
const requests = new Map();
const gateway = http.createServer(async (req, res) => {
  const reply = (status, value) => { res.writeHead(status, {'Content-Type': 'application/json'}); res.end(JSON.stringify(value)); };
  if (req.method !== 'POST' || req.url !== '/worker/browser') { reply(404, failure('invalid_request')); return; }
  const grant = grants.get(req.headers.authorization);
  if (!grant) { reply(403, failure('not_holder')); return; }
  try {
    const chunks = []; let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_COMMAND_BYTES) { reply(413, failure('message_too_large')); return; }
      chunks.push(chunk);
    }
    const body = decodeJSON(Buffer.concat(chunks));
    if (!['call', 'status'].includes(body.operation) || body.attempt !== grant.attempt || body.epoch !== grant.epoch) {
      reply(403, failure('stale_epoch')); return;
    }
    // Identity comes from this test grant, never from caller-supplied fields.
    requests.set(grant.run_id, (requests.get(grant.run_id) || 0) + 1);
    reply(200, await service.dispatch({operation: body.operation, project_id: project, run_id: grant.run_id,
      attempt: grant.attempt, epoch: body.epoch, request_id: body.request_id, arguments: body.arguments}));
  } catch { reply(400, failure('invalid_request')); }
});
await new Promise(resolve => site.listen(0, '127.0.0.1', resolve));
await new Promise(resolve => gateway.listen(0, '127.0.0.1', resolve));
const siteUrl = `http://127.0.0.1:${site.address().port}`;
const gatewayUrl = `http://127.0.0.1:${gateway.address().port}/worker`;
const envelope = (operation, step, extra = {}) => ({operation, project_id: project, run_id: `${project}/g001/execute/${step}`, attempt: 1, ...extra});

function chromeRoots() {
  return execFileSync('ps', ['-eo', 'pid=,ppid=,args='], {encoding: 'utf8', timeout: 5000}).split('\n')
    .filter(line => line.includes('--user-data-dir=') && line.includes(serviceEnv.CYBER_AGENT_BROWSER_STATE_ROOT) && !line.includes('--type='))
    .map(line => Number(line.trim().split(/\s+/)[0])).sort((a, b) => a - b);
}
async function runPi(mode, step, epoch) {
  const work = path.join(root, mode);
  const home = path.join(work, 'home'), agentDir = path.join(work, 'agent');
  await fs.mkdir(home, {recursive: true, mode: 0o700}); await fs.mkdir(agentDir, {mode: 0o700});
  await fs.writeFile(path.join(agentDir, 'settings.json'), JSON.stringify({packages: [], extensions: []}), {mode: 0o600});
  const resultFile = path.join(work, 'result.json');
  const token = `invented-fixture-${mode}`;
  const runId = `${project}/g001/execute/${step}`;
  grants.set(`Bearer ${token}`, {run_id: runId, attempt: 1, epoch});
  const child = spawn('pi', ['--mode', 'json', '--no-session', '-e', path.join(moduleDir, 'shared-pi-probe.mjs')], {
    cwd: work, stdio: ['pipe', 'pipe', 'pipe'], env: {...baseEnv, HOME: home, PI_CODING_AGENT_DIR: agentDir,
      CYBER_AGENT_BROWSER_FIXTURE: '1', AGENT_DISPATCHER_BROWSER_ACCESS: 'project',
      AGENT_DISPATCHER_RUN_ID: runId, AGENT_DISPATCHER_ATTEMPT: '1', AGENT_DISPATCHER_BROWSER_EPOCH: epoch,
      AGENT_DISPATCHER_WORKER_BASE_URL: gatewayUrl, AGENT_DISPATCHER_WORKER_TOKEN: token,
      PI_SHARED_FIXTURE_MODE: mode, PI_SHARED_FIXTURE_SITE: siteUrl, PI_SHARED_FIXTURE_RESULT: resultFile},
  });
  child.stdin.end();
  let stdout = '', stderr = '', timedOut = false;
  const collect = (which, chunk) => {
    if (which === 'out') stdout = (stdout + chunk.toString()).slice(-64 * 1024);
    else stderr = (stderr + chunk.toString()).slice(-64 * 1024);
  };
  child.stdout.on('data', chunk => collect('out', chunk));
  child.stderr.on('data', chunk => collect('err', chunk));
  let killTimer;
  const timer = setTimeout(() => { timedOut = true; child.kill('SIGTERM'); killTimer = setTimeout(() => child.kill('SIGKILL'), 3000); }, 120_000);
  const exit = await new Promise((resolve, reject) => { child.once('error', reject); child.once('close', (code, signal) => resolve({code, signal})); });
  clearTimeout(timer); clearTimeout(killTimer);
  let report;
  try { report = JSON.parse(await fs.readFile(resultFile, 'utf8')); }
  catch { report = {passed: false, failed: 'real Pi did not reach the fixture session_start'}; }
  assert.equal(timedOut, false, 'real Pi process exited within the fixture deadline');
  assert.equal(exit.code, 0, JSON.stringify({phase: mode, exit, fixture: report.failed,
    loaderFailure: /failed to load|error loading|Cannot find module/i.test(stdout + stderr),
    diagnostic: report.passed ? undefined : (stderr || stdout).slice(-600)}));
  assert.equal(report.passed, true, report.failed);
  assert.equal(report.browser_epoch, epoch);
  assert((requests.get(runId) || 0) > 0, 'real Pi sent browser requests over HTTP');
  return {pid: report.pid, code: exit.code, shutdown_seen: report.shutdown_seen, calls: report.calls, originalProof: report.originalProof,
    requests: requests.get(runId), token, runId, stdoutBytes: Buffer.byteLength(stdout), stderrBytes: Buffer.byteLength(stderr)};
}

try {
  const a = await service.dispatch(envelope('claim', 'i001')); assert(a.ok);
  const first = await runPi('login', 'i001', a.result.epoch);
  const rootsA = chromeRoots(); assert.equal(rootsA.length, 2, 'both account browsers stay alive after Pi exits');
  assert.equal(backendCreated, 2); assert.equal(backendClosed, 0, 'Pi A exit must not close the service backend');
  assert.equal(service.status().run_id, first.runId, 'Pi shutdown cannot release browser control itself');
  const releaseA = await service.dispatch(envelope('release', 'i001', {epoch: a.result.epoch})); assert(releaseA.result.released);
  assert(first.originalProof.startsWith(serviceEnv.CYBER_AGENT_BROWSER_STATE_ROOT + path.sep));
  assert((await fs.stat(first.originalProof)).size > 0, 'Run release preserves the original project proof image');
  grants.delete(`Bearer ${first.token}`);
  const b = await service.dispatch(envelope('claim', 'i002')); assert(b.ok);
  assert.notEqual(a.result.epoch, b.result.epoch); assert.equal(a.result.session_id, b.result.session_id);
  const second = await runPi('continue', 'i002', b.result.epoch);
  assert.notEqual(first.pid, second.pid, 'two independent real Pi processes');
  assert.deepEqual(chromeRoots(), rootsA, 'same Chrome process survives both real Pi clients');
  assert.equal(backendCreated, 2); assert.equal(backendClosed, 0);
  assert((await service.dispatch(envelope('release', 'i002', {epoch: b.result.epoch}))).result.released);
  await service.close(); assert.equal(backendClosed, 2);
  console.log(JSON.stringify({fixture: 'two-real-pi-shared-service', result: 'PASS', piVersion,
    distinctPiProcesses: true, asyncExtensionLoaded: true, httpRequests: first.requests + second.requests,
    accountBrowsers: 2, sameChromeProcesses: true, sameLivePageAndSessionStorage: true, crossRunLogin: true,
    adapterResetAcrossRuns: true, originalArtifactsPreserved: true,
    shutdownEventsSeen: first.shutdown_seen && second.shutdown_seen, serviceClosedOnlyAtProjectEnd: true}));
} finally {
  await service.close();
  await new Promise(resolve => gateway.close(resolve));
  await new Promise(resolve => site.close(resolve));
  // All profiles, state and logs exist only in the disposable container's /tmp.
}
