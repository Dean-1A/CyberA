import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import {serveBrowserService} from './browser-service-server.mjs';
import {requestBrowserService} from './browser-service-client.mjs';
import {registerIdentitySessions} from './session-extension.mjs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {BrowserService} from './browser-service-core.mjs';
import {createBetterWrightBackend} from './browser-service-backend.mjs';
assert.equal(process.env.CYBER_AGENT_BROWSER_FIXTURE, '1');
const sdk = JSON.parse(await fs.readFile(new URL('../../package.json', import.meta.resolve('betterwright')), 'utf8'));
assert.equal(sdk.version, JSON.parse(await fs.readFile(new URL('./package.json', import.meta.url), 'utf8')).dependencies.betterwright);
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'identity-fixture-'));
const project = 'proj_' + 'c'.repeat(32);
const run = {project_id: project, run_id: project + '/g001/execute/i001', attempt: 1};
const env = {CYBER_AGENT_BROWSER_STATE_ROOT: root, CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX: 'disabled'};
const sessions = new Map(); let sequence = 0;
const site = http.createServer(async (req, res) => {
  if (req.url === '/worker/browser') {
    assert.equal(req.headers.authorization, 'Bearer fixture-worker');
    const chunks=[]; for await (const chunk of req) chunks.push(chunk);
    const body=JSON.parse(Buffer.concat(chunks));
    const result=await ipc({...body, arguments:{...body.arguments, policy}});
    res.writeHead(result.ok ? 200 : 409, {'Content-Type':'application/json'}).end(JSON.stringify(result)); return;
  }
  const url = new URL(req.url, 'http://localhost');
  const token = req.headers.cookie?.match(/sid=([^;]+)/)?.[1];
  let user = sessions.get(token) ?? sessions.get(req.headers.authorization?.replace('Bearer ', ''));
  if (url.pathname.startsWith('/bearer')) user = sessions.get(req.headers.authorization?.replace('Bearer ', ''));
  if (url.pathname === '/device-me') {res.end(JSON.stringify({user: req.headers['x-device'] ? 'A' : 'unknown'})); return;}
  res.setHeader('Content-Type', 'application/json');
  if (url.pathname === '/login') {
    const account = url.searchParams.get('user');
    const sid = account + '-' + (++sequence);
    sessions.set(sid, account);
    res.setHeader('Set-Cookie', `sid=${sid}; Path=/; HttpOnly; SameSite=Lax`);
    res.end(JSON.stringify({user: account}));
  } else if (url.pathname === '/popup') {
    res.setHeader('Content-Type', 'text/html');
    res.end("<title>popup</title><script>sessionStorage.setItem('page-token','fixture-page-B');history.replaceState(null,'','/page')</script>");
  } else if (url.pathname === '/slow-json') {
    res.writeHead(200, {'Content-Type':'application/json'});res.write('{"user":');
  } else if (url.pathname === '/page') {
    res.setHeader('Content-Type', 'text/html'); res.end('<title>fixture</title>');
  } else if (!user) res.writeHead(401).end(JSON.stringify({error: 'anonymous'}));
  else if (url.pathname === '/me' || url.pathname === '/bearer-me') res.end(JSON.stringify({user}));
  else if (url.pathname.startsWith('/objects/')) {
    const objectOwner = url.pathname.split('/').at(-1);
    res.writeHead(user === objectOwner ? 200 : 403).end(JSON.stringify({user, objectOwner}));
  } else res.writeHead(404).end();
});
await new Promise(resolve => site.listen(0, '127.0.0.1', resolve));
const origin = 'http://127.0.0.1:' + site.address().port;
let recorded = 0;
const proxy = http.createServer((req, res) => {
  const target = new URL(req.url);
  assert.equal(target.origin, origin);
  recorded++;
  const forwarded = http.request(target, {method:req.method, headers:req.headers}, response => {
    res.writeHead(response.statusCode, response.headers); response.pipe(res);
  });
  forwarded.on('error', () => res.destroy()); req.pipe(forwarded);
});
proxy.on('connect', (req, socket, head) => {
  const [host, port] = req.url.split(':');
  assert.equal(host, '127.0.0.1'); assert.equal(Number(port), site.address().port);
  recorded++;
  const upstream=net.connect(Number(port),host,()=>{socket.write('HTTP/1.1 200 Connection Established\r\n\r\n'); if(head.length) upstream.write(head); socket.pipe(upstream); upstream.pipe(socket);});
  upstream.on('error',()=>socket.destroy()); socket.on('error',()=>upstream.destroy());
});
await new Promise(resolve=>proxy.listen(0,'127.0.0.1',resolve));
env.HTTPS_PROXY='http://127.0.0.1:'+proxy.address().port;
const service = new BrowserService({backendFactory: info => createBetterWrightBackend(info, env), log() {}});
service.identities.env = env;
const socketPath=path.join(root,'browser-service.sock');
const ipcServer=await serveBrowserService({service,socketPath});
const ipc = args => requestBrowserService({...run, ...args},{socketPath});
const policy = {site: origin, accounts: ['A', 'B']};
const identity = (args, extra = {}) => ipc({operation: 'identity', request_id: randomUUID(), arguments: {policy, site: origin, ...args}, ...extra});
const ok = receipt => { assert.equal(receipt.ok, true, JSON.stringify(receipt)); return receipt.result; };
let epoch;
async function browser(account, code) {
  const receipt = await ipc({operation: 'call', epoch, request_id: randomUUID(), arguments: {account, tool: 'browser', arguments: {code}}});
  ok(receipt); assert.notEqual(receipt.result.isError, true, JSON.stringify(receipt)); return receipt.result;
}
async function publish(account, baseline = {}) {
  const ticket = randomUUID();
  ok(await ipc({operation: 'takeover', epoch, request_id: ticket, arguments: {account, ticket, expires_at: Date.now()/1000 + 120}}));
  const snapshot = ok(await ipc({operation: 'human', epoch, request_id: randomUUID(), arguments: {account, ticket, action: 'publish_identity', text: JSON.stringify({url: origin + '/me', pointer: '/user', expected: account, ...baseline})}}));
  ok(await ipc({operation: 'handback', epoch, request_id: randomUUID(), arguments: {account, ticket}}));
  return snapshot;
}
const ref = snapshot => ({site: snapshot.site, account: snapshot.account, version: snapshot.version});
// The only way a non-browser Step uses an identity: a grant, which the gateway
// resolves (identity_inject) and adds to the request it forwards.
async function viaGateway(snapshotRef, url, extra = {}) {
  const grant = await identity({action: 'gateway_grant', ...snapshotRef}, extra);
  if (!grant.ok) return grant;
  const creds = await service.dispatch({project_id: extra.project_id ?? project, run_id: (extra.project_id ?? project) + '/gateway/identity',
    attempt: 1, operation: 'identity_inject', arguments: {token: grant.result.value, url}});
  if (!creds.ok) return creds;
  const headers = {};
  if (creds.result.cookie) headers.Cookie = creds.result.cookie;
  if (creds.result.authorization) headers.Authorization = creds.result.authorization;
  const response = await fetch(url, {headers, redirect: 'manual'});
  return {ok: true, result: {status: response.status, body: await response.text(), identity: grant.result.identity}};
}
try {
  epoch = ok(await ipc({operation: 'claim'})).epoch;
  for (const account of ['A', 'B']) await browser(account, `await page.goto(${JSON.stringify(origin + '/login?user=')} + ${JSON.stringify(account)}); await page.evaluate(() => {localStorage.setItem('service', ${JSON.stringify(account)}); sessionStorage.setItem('service', ${JSON.stringify(account)});}); return {ready:true};`);
  const a = await publish('A'), b = await publish('B');
  assert.equal(a.http_portable, true); assert.equal(a.browser_portable, true);
  assert.notEqual(a.version, b.version);
  for (const [snapshot, user] of [[a, 'A'], [b, 'B']]) {
    for (const objectOwner of ['A', 'B']) {
      const result = ok(await viaGateway(ref(snapshot), origin + '/objects/' + objectOwner));
      assert.equal(result.status, user === objectOwner ? 200 : 403);
      assert.equal(JSON.parse(result.body).user, user);
      assert.equal(result.identity.version, snapshot.version);
    }
  }
  assert.equal((await identity({action: 'gateway_grant', account: 'anonymous'})).error.code, 'invalid_request');
  assert.equal((await identity({action: 'gateway_grant', account: 'B'})).error.code, 'invalid_request');
  // The browser service sends no request for the Agent; the retired http action is refused.
  assert.equal((await identity({action: 'http', ...ref(a), url: origin + '/me'})).error.code, 'invalid_request');
  const anonymousBrowser=ok(await identity({action:'open',account:'anonymous'}));
  const anonymousResult=ok(await identity({action:'call',experiment:anonymousBrowser.experiment,code:`return await page.evaluate(async()=>({status:(await fetch('/me')).status,local:localStorage.getItem('service'),session:sessionStorage.getItem('service')}));`}));
  assert.deepEqual(JSON.parse(anonymousResult.content.find(item=>item.type==='text').text).result,{status:401,local:null,session:null});
  ok(await identity({action:'close',experiment:anonymousBrowser.experiment}));
  assert.equal((await viaGateway(ref(a), 'http://localhost:1/me')).error.code, 'identity_scope');
  const experiment = ok(await identity({action: 'open', ...ref(b)}));
  const page = ok(await identity({action: 'call', experiment: experiment.experiment, code: `return await page.evaluate(async () => ({me: await (await fetch('/me')).json(), local: localStorage.getItem('service'), session: sessionStorage.getItem('service')}));`}));
  const data = JSON.parse(page.content.find(item => item.type === 'text').text).result;
  assert.deepEqual(data, {me: {user: 'B'}, local: 'B', session: 'B'});
  ok(await identity({action: 'close', experiment: experiment.experiment}));
  // A Run without the project page has never claimed it; grants work during takeover.
  const ticket = randomUUID();
  ok(await ipc({operation: 'takeover', epoch, request_id: ticket, arguments: {account: 'A', ticket, expires_at: Date.now()/1000+120}}));
  const otherRun = {...run, run_id: project + '/g001/execute/http'};
  assert.equal(ok(await viaGateway(ref(b), origin + '/me', otherRun)).status, 200);
  ok(await ipc({operation: 'handback', epoch, request_id: randomUUID(), arguments: {account: 'A', ticket}}));
  sessions.forEach((user, sid) => {if (user === 'A') sessions.delete(sid);});
  assert.equal((await viaGateway(ref(a), origin + '/me')).error.code, 'identity_unverified');
  assert.equal(ok(await viaGateway(ref(b), origin + '/me')).status, 200);
  await browser('A', `await page.goto(${JSON.stringify(origin + '/login?user=A')}); return {ready:true};`);
  const refreshed = await publish('A');
  assert.notEqual(refreshed.version, a.version);
  assert.equal((await viaGateway(ref(a), origin + '/me')).error.code, 'identity_stale');
  assert.equal(ok(await viaGateway(ref(refreshed), origin + '/me')).status, 200);
  // A repeated request id returns the same grant; it never issues a second one.
  const request_id = randomUUID(), arguments_ = {policy, action: 'gateway_grant', ...ref(b)};
  const first = ok(await ipc({operation: 'identity', request_id, arguments: arguments_}));
  assert.deepEqual(ok(await ipc({operation: 'identity', request_id, arguments: arguments_})), first);
  for (const accounts of [[], ['A']]) {
    const result = ok(await identity({action: 'list', policy: {site: origin, accounts}}));
    assert.equal(result.sessions.length, accounts.length);
    assert.equal((await identity({action: 'gateway_grant', ...ref(b), policy: {site: origin, accounts}})).error.code, 'invalid_request');
  }
  const otherProject = 'proj_' + 'd'.repeat(32);
  assert.equal((await identity({action: 'gateway_grant', ...ref(b)}, {project_id: otherProject, run_id: otherProject+'/g001/execute/i001'})).error.code, 'project_mismatch');
  // Same-origin token storage is selected by the Operator, never inferred from traffic.
  sessions.set('fixture-bearer-A', 'A');
  await browser('A', `await page.evaluate(() => localStorage.setItem('token', 'fixture-bearer-A')); return {ready:true};`);
  const bearer = await publish('A', {url: origin + '/bearer-me', bearer: {storage: 'local', key: 'token'}});
  assert.equal(bearer.http_portable, true);
  assert.equal(JSON.parse(ok(await viaGateway(ref(bearer), origin+'/bearer-me')).body).user, 'A');
  const bearerBrowser = ok(await identity({action: 'open', ...ref(bearer)}));
  ok(await identity({action: 'close', experiment: bearerBrowser.experiment}));
  // Same URL, separate per-tab identities: the SDK's selected page is the source.
  sessions.set('fixture-page-A','A');sessions.set('fixture-page-B','B');
  await browser('A', `await page.goto(${JSON.stringify(origin+'/page')}); await page.evaluate(()=>{sessionStorage.setItem('page-token','fixture-page-A'); window.open('/popup');}); await page.waitForTimeout(500); await usePage(0); return {ready:true};`);
  const activeBackend=await service.backend('A');
  const tabBaseline={url:origin+'/bearer-me',pointer:'/user',expected:'A',bearer:{storage:'session',key:'page-token'}};
  assert.equal(await activeBackend.baseline({...tabBaseline,expected:'B'}),false);
  assert.equal(await activeBackend.baseline(tabBaseline),true);
  assert.equal((await activeBackend.exportState(origin)).sessions[origin]['page-token'],'fixture-page-A');
  const tabSnapshot=await publish('A',{url:tabBaseline.url,bearer:tabBaseline.bearer});
  assert.equal(JSON.parse(ok(await viaGateway(ref(tabSnapshot),tabBaseline.url)).body).user,'A');
  await browser('A', `await usePage(1); return {ready:true};`);
  assert.equal(await activeBackend.baseline({...tabBaseline,expected:'B'}),true);
  assert.equal((await activeBackend.exportState(origin)).sessions[origin]['page-token'],'fixture-page-B');
  await browser('A', `await usePage(0); return {ready:true};`);
  // If a popup changes the active tab during capture, discard the whole snapshot.
  await browser('A', `await page.evaluate(()=>{const raw=window.fetch;window.fetch=async (url,options)=>{if(String(url).includes('switch-tab')){window.open('/popup');await new Promise(resolve=>setTimeout(resolve,300));}return raw(url,options);};}); return {ready:true};`);
  await assert.rejects(activeBackend.captureIdentity(origin,{...tabBaseline,url:origin+'/bearer-me?switch-tab'}),error=>error.code==='identity_unverified');
  await browser('A', `await usePage(0); return {ready:true};`);
  // A stalled JSON body cannot indefinitely retain a verification lease.
  const slowStarted=Date.now();
  const slowResult=await activeBackend.baseline({...tabBaseline,url:origin+'/slow-json'});
  assert.equal(slowResult,false);assert.ok(Date.now()-slowStarted<14000);
  // Keep device-bound/browser-only credentials explicit. Cookie alone cannot assert it.
  await browser('A', `await page.evaluate(() => {const raw = window.fetch; window.fetch = (url, options={}) => raw(url, {...options, headers: {...options.headers, 'X-Device': 'fixture'}});}); return {ready:true};`);
  const device = await publish('A', {url: origin+'/device-me'});
  assert.equal(device.http_portable, false);
  assert.equal((await identity({action: 'gateway_grant', ...ref(device)})).error.code, 'identity_nonportable');
  assert.equal((await identity({action: 'open', ...ref(device)})).error.code, 'identity_unverified');
  // An explicit live continuation takes only A. B's Operator lane stays available.
  assert.equal((await identity({action: 'live_open', ...ref(device)})).error.code, 'browser_busy');
  ok(await ipc({operation: 'release', epoch}));
  const live = ok(await identity({action: 'live_open', ...ref(device)}));
  const ticketB = 'operator-b-' + randomUUID();
  const prepB = {project_id: project, run_id: project+'/login/'+ticketB, attempt: 1};
  const preparedB = ok(await service.dispatch({...prepB, operation: 'prepare', request_id: ticketB, arguments: {independent: true, account:'B', ticket: ticketB, expires_at: Date.now()/1000+120}}));
  assert.equal(preparedB.human_account, 'B');
  assert.equal((await service.dispatch({...prepB, operation: 'prepare', request_id: 'other', arguments: {independent: true, account:'A', ticket:'other'}})).ok, false);
  ok(await service.dispatch({...prepB, operation: 'handback', epoch: preparedB.epoch, request_id: 'done-b', arguments: {account:'B', ticket:ticketB}}));
  // The legacy claim above intentionally fences both pages; releasing it allows account lanes.
  // live_open while a legacy lease exists is checked separately below.
  ok(await identity({action: 'close', experiment: live.experiment}));
  const reopened=ok(await identity({action:'live_open',...ref(device)}));
  assert.notEqual(reopened.experiment,live.experiment);
  ok(await identity({action:'close',experiment:reopened.experiment}));
  const backendA = await service.backend('A');
  await backendA.call('browser', {code: `await page.evaluate(() => new Promise((resolve,reject) => {const request = indexedDB.open('device', 1); request.onupgradeneeded = () => request.result.createObjectStore('keys'); request.onsuccess = () => {request.result.close(); resolve(true);}; request.onerror = reject;})); return {ready:true};`}, randomUUID(), 40000);
  const nonportable = await service.identities.publish(project, 'A', {url:origin+'/device-me', pointer:'/user', expected:'A'}, backendA);
  assert.equal(nonportable.browser_portable, false);
  assert.equal((await identity({action:'open', ...ref(nonportable)})).error.code, 'identity_nonportable');
  assert.equal(ok(await viaGateway(ref(b), origin+'/me')).status, 200);
  let tool;
  await registerIdentitySessions({registerTool:item=>{tool=item;}},{env:{
    AGENT_DISPATCHER_RUN_ID:run.run_id, AGENT_DISPATCHER_ATTEMPT:'1',
    AGENT_DISPATCHER_IDENTITY_SESSIONS:JSON.stringify(policy),
    AGENT_DISPATCHER_WORKER_BASE_URL:origin+'/worker', AGENT_DISPATCHER_WORKER_TOKEN:'fixture-worker',
  }});
  const toolResult=await tool.execute('tool-grant-b',{action:'gateway_grant',...ref(b)});
  assert.notEqual(toolResult.isError,true,JSON.stringify(toolResult));
  assert.equal(toolResult.details.header,'X-CyberAgent-Identity');
  // What the Agent receives holds no session value of any account.
  for (const sid of sessions.keys()) assert.equal(JSON.stringify(toolResult).includes(sid),false);
  const toolCreds=ok(await service.dispatch({project_id:project,run_id:project+'/gateway/identity',attempt:1,operation:'identity_inject',arguments:{token:toolResult.details.value,url:origin+'/me'}}));
  assert.equal((await (await fetch(origin+'/me',{headers:{Cookie:toolCreds.cookie}})).json()).user,'B');
  const visible=ok(await identity({action:'list'}));
  assert.equal(JSON.stringify(visible).includes('fixture-bearer-A'),false);
  const secondService=new BrowserService({backendFactory:info=>createBetterWrightBackend(info,env),log(){}});
  secondService.identities.env=env;
  const other='proj_'+'e'.repeat(32);
  const missing=await secondService.dispatch({project_id:other,run_id:other+'/g001/execute/i001',attempt:1,operation:'identity',request_id:randomUUID(),arguments:{policy,action:'gateway_grant',...ref(b)}});
  assert.equal(missing.error.code,'identity_unverified');
  await secondService.close();
  const restarted=new BrowserService({backendFactory:info=>createBetterWrightBackend(info,env),log(){}});
  restarted.identities.env=env;
  const replay=await restarted.dispatch({...run,operation:'identity',request_id,arguments:arguments_});
  assert.equal(replay.error.code,'result_unknown');
  await restarted.close();
  assert.ok(recorded > 10, 'browser pages and browser service baseline checks must traverse the recording proxy');
  console.log(JSON.stringify({result:'PASS', sdkVersion:sdk.version, recordedProxyConnections:recorded, cases:['A/B same-name cookies','A reads A/B reads B','cross-identity 403 with baseline','anonymous browser 401','localStorage/sessionStorage','Bearer','device-bound live session','IndexedDB fail-closed','independent A/B operator lanes','revoke and refresh A preserve B','explicit version and project ownership','none/single/dual','Worker extension grant and private IPC','no grant replay','gateway path only, no browser service http','same-URL tab identity binding','reject active-tab drift during capture','bounded baseline JSON read','reopen live account in same Run']}));
} finally {
  await service.identities.release(run.run_id, run.attempt);
  await service.close();
  await ipcServer.close();
  await new Promise(resolve=>proxy.close(resolve));
  await new Promise(resolve => site.close(resolve));
  await fs.rm(root, {recursive: true, force: true});
}
