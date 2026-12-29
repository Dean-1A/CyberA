import assert from 'node:assert/strict';
import {test} from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomUUID, createHash} from 'node:crypto';
import {BrowserService} from './browser-service-core.mjs';
import {RETIRED_TTL_MS, identityEquals, validateBaseline, evaluateBaseline, isReadOnlyGraphQL} from './identity-sessions.mjs';
import {BrowserServiceError} from './browser-service-protocol.mjs';
const project='proj_'+'f'.repeat(32);
const grant={project_id:project,run_id:project+'/g001/execute/i001',attempt:1};
const policy={site:'https://fixture.test',accounts:['A','B']};
const snapshot={project_id:project,site:policy.site,account:'A',version:randomUUID(),
  state:{cookies:[],origins:[]},baseline:{url:policy.site+'/me',pointer:'/user',expected:'A'},browser_portable:true};
async function fixture(t, factory) {
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'identity-regression-'));
  const service=new BrowserService({backendFactory:factory,log(){}});
  service.project=project;
  service.identities.env={CYBER_AGENT_BROWSER_STATE_ROOT:root};
  service.identities.snapshot=async()=>snapshot;
  t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const send=args=>service.dispatch({...grant,operation:'identity',request_id:randomUUID(),
    arguments:{policy,site:policy.site,account:'A',version:snapshot.version,...args}});
  return {service,send};
}
test('a Run may close and reopen its account live page under a fresh lease', async t=>{
  let calls=0;
  const {service,send}=await fixture(t,async()=>({baseline:async()=>true,close:async()=>{},release:async()=>{},call:async()=>{calls++;return {done:true};}}));
  const first=await send({action:'live_open'}); assert.equal(first.ok,true);
  const firstEpoch=service.lane('A').lease.epoch;
  assert.equal((await send({action:'close',experiment:first.result.experiment})).ok,true);
  const second=await send({action:'live_open'}); assert.equal(second.ok,true,JSON.stringify(second));
  assert.notEqual(second.result.experiment,first.result.experiment);
  assert.notEqual(service.lane('A').lease.epoch,firstEpoch);
  assert.equal((await send({action:'call',experiment:first.result.experiment,code:'return 1;'})).ok,false);
  assert.equal((await send({action:'call',experiment:second.result.experiment,code:'return 1;'})).ok,true);
  assert.equal(calls,1);
  assert.equal((await service.close()).ok,true);
});
test('failed opening retains a backend whose close failed for later Run cleanup', async t=>{
  let closeCalls=0, refuseClose=true, navigations=0;
  const {service,send}=await fixture(t,async()=>({navigate:async()=>{navigations++;throw Error('navigation failed');},
    close:async()=>{closeCalls++;if(refuseClose)throw Error('close failed');}}));
  service.identities.capacity=1;
  const opened=await send({action:'open'}); assert.equal(opened.ok,false);
  assert.equal(service.identities.experiments.size,1);
  const [id,experiment]=[...service.identities.experiments][0];
  assert.equal(experiment.failed,true); assert.equal(experiment.pending,false);
  assert.equal((await send({action:'open'})).error.code,'browser_busy');
  assert.equal(navigations,1);
  assert.equal((await send({action:'call',experiment:id,code:'return 1;'})).ok,false);
  await assert.rejects(service.identities.release(grant.run_id,grant.attempt));
  assert.equal(service.identities.experiments.size,1);
  refuseClose=false;
  await service.identities.release(grant.run_id,grant.attempt);
  assert.equal(service.identities.experiments.size,0);
  assert.equal(closeCalls,3);assert.equal(navigations,1);
  assert.equal((await service.close()).ok,true);
});
test('failed live identity verification retains a lease whose release failed', async t=>{
  let failRelease=true;
  const {service,send}=await fixture(t,async()=>({baseline:async()=>false,close:async()=>{},
    release:async()=>{if(failRelease)throw Error('release failed');}}));
  assert.equal((await send({action:'live_open'})).ok,false);
  assert.equal(service.identities.experiments.size,1);
  assert.ok(service.lane('A').lease);
  failRelease=false;
  await service.identities.release(grant.run_id,grant.attempt);
  assert.equal(service.identities.experiments.size,0);
  assert.equal(service.lane('A').lease,null);
  assert.equal((await service.close()).ok,true);
});

const grantFor = (n, attempt = 1) => ({project_id: project, run_id: project + '/g001/execute/i' + n, attempt});
async function fixtureAt(t, root, options) {
  const service = new BrowserService({backendFactory: async () => ({}), log() {}, ...options});
  service.project = project;
  service.identities.env = {CYBER_AGENT_BROWSER_STATE_ROOT: root};
  const send = (g, args = {}, request_id = randomUUID()) => service.dispatch({...g, operation: 'identity', request_id,
    arguments: {policy, action: 'list', site: policy.site, account: 'A', ...args}});
  return {service, send, directory: service.identities.directory(project)};
}
async function scratch(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'identity-lifecycle-'));
  t.after(() => fs.rm(root, {recursive: true, force: true}));
  return root;
}
const names = async directory => fs.readdir(directory).catch(() => []);

test('rotating 20000 grants never hits request_limit and leaves no receipts behind', async t => {
  const {service, send, directory} = await fixtureAt(t, await scratch(t));
  const batch = 100, total = 20000;
  for (let start = 0; start < total; start += batch) {
    await Promise.all(Array.from({length: batch}, async (_, k) => {
      const g = grantFor(start + k);
      const response = await send(g);
      assert.equal(response.ok, true, JSON.stringify(response));
      assert.equal((await service.dispatch({...g, operation: 'identity_release'})).ok, true);
    }));
    assert.equal(service.identities.grants.size, 0);
  }
  assert.deepEqual(await names(path.join(directory, 'grants')), []);
  const flat = await names(directory);
  assert.equal(flat.filter(name => name.startsWith('receipt-')).length, 0);
  assert.equal(flat.filter(name => name.startsWith('retired-')).length, total);
  assert.equal((await send(grantFor(1))).error.code, 'not_holder');
});

test('release drops the grant memory and disk receipts; a released grant answers not_holder', async t => {
  const {service, send, directory} = await fixtureAt(t, await scratch(t));
  const g = grantFor(1), other = grantFor(2);
  assert.equal((await send(g, {}, 'r1')).ok, true);
  assert.equal((await send(other, {}, 'o1')).ok, true);
  const record = service.identities.grants.get(JSON.stringify([g.run_id, g.attempt]));
  assert.equal(record.receipts.size, 1);
  assert.ok(record.memoBytes > 0);
  assert.equal((await names(path.join(directory, 'grants'))).length, 2);
  assert.equal((await service.dispatch({...g, operation: 'identity_release'})).ok, true);
  assert.equal(service.identities.grants.size, 1);
  assert.equal((await names(path.join(directory, 'grants'))).length, 1);
  assert.equal((await names(directory)).filter(name => name.startsWith('retired-')).length, 1);
  // Neither the same request id (formerly memoized) nor a fresh one is answered.
  assert.equal((await send(g, {}, 'r1')).error.code, 'not_holder');
  assert.equal((await send(g, {}, 'r2')).error.code, 'not_holder');
  assert.equal(service.identities.grants.size, 1);
  assert.equal((await send(other, {}, 'o2')).ok, true); // other grants are unaffected
  // Re-releasing is idempotent.
  assert.equal((await service.dispatch({...g, operation: 'identity_release'})).ok, true);
});

test('each grant has its own request cap; a full grant does not starve others', async t => {
  const {service, send} = await fixtureAt(t, await scratch(t));
  assert.equal(service.identities.maxRequests, 512);
  const g = grantFor(1);
  for (let i = 0; i < 512; i++) assert.equal((await send(g, {}, 'r' + i)).ok, true, 'request ' + i);
  assert.equal((await send(g, {}, 'overflow')).error.code, 'request_limit');
  // Memoized duplicates still deduplicate when the grant is full.
  assert.equal((await send(g, {}, 'r0')).ok, true);
  assert.equal((await send(grantFor(2), {}, 'first')).ok, true);
  assert.equal((await send(g, {action: 'close', experiment: 'missing'}, 'r0')).error.code, 'request_conflict');
  assert.equal((await service.dispatch({...g, operation: 'identity_release'})).ok, true);
  assert.equal(service.identities.grants.has(JSON.stringify([g.run_id, g.attempt])), false);
});

test('a restarted browser service reports result_unknown/request_conflict for old receipts and never replays', async t => {
  const root = await scratch(t);
  const first = await fixtureAt(t, root);
  const g = grantFor(1);
  assert.equal((await first.send(g, {}, 'r1')).ok, true);
  const second = await fixtureAt(t, root);
  assert.equal((await second.send(g, {}, 'r1')).error.code, 'result_unknown');
  assert.equal((await second.send(g, {account: 'B'}, 'r1')).error.code, 'request_conflict');
  assert.equal((await second.send(g, {}, 'r2')).ok, true);
  assert.equal((await second.service.dispatch({...g, operation: 'identity_release'})).ok, true);
  const third = await fixtureAt(t, root);
  assert.equal((await third.send(g, {}, 'r1')).error.code, 'not_holder');
  assert.equal((await third.send(g, {}, 'r3')).error.code, 'not_holder');
});

test('stale retired markers, flat receipts and orphan grant directories are swept', async t => {
  const root = await scratch(t);
  const {service, send, directory} = await fixtureAt(t, root);
  const old = grantFor(1), recent = grantFor(2), live = grantFor(3);
  for (const g of [old, recent]) {
    assert.equal((await send(g)).ok, true);
    assert.equal((await service.dispatch({...g, operation: 'identity_release'})).ok, true);
  }
  assert.equal((await send(live)).ok, true);
  const digestOf = value => createHash('sha256').update(value).digest('hex');
  const marker = g => path.join(directory, 'retired-' + digestOf(JSON.stringify([g.run_id, g.attempt])) + '.json');
  const longAgo = new Date(Date.now() - RETIRED_TTL_MS - 60_000);
  await fs.utimes(marker(old), longAgo, longAgo);
  const orphan = path.join(directory, 'grants', 'f'.repeat(64));
  await fs.mkdir(orphan, {recursive: true}); await fs.utimes(orphan, longAgo, longAgo);
  const legacy = path.join(directory, 'receipt-' + 'e'.repeat(64) + '.json');
  await fs.writeFile(legacy, '{}'); await fs.utimes(legacy, longAgo, longAgo);
  const liveDirectory = path.join(directory, 'grants', digestOf(JSON.stringify([live.run_id, live.attempt])));
  await fs.utimes(liveDirectory, longAgo, longAgo);
  service.identities.retired.set(JSON.stringify([old.run_id, old.attempt]), longAgo.getTime());
  await service.identities.sweep(project);
  await assert.rejects(fs.access(marker(old)));
  await fs.access(marker(recent));
  await assert.rejects(fs.access(orphan));
  await assert.rejects(fs.access(legacy));
  await fs.access(liveDirectory); // a live grant keeps its receipts however idle
  assert.equal(service.identities.retired.has(JSON.stringify([old.run_id, old.attempt])), false);
  assert.equal(service.identities.retired.has(JSON.stringify([recent.run_id, recent.attempt])), true);
});
test('identity baselines match scalar ids by their text but never structures', ()=>{
  assert.equal(identityEquals('alice','alice'),true);
  assert.equal(identityEquals(42,'42'),true);
  assert.equal(identityEquals(true,'true'),true);
  assert.equal(identityEquals(42,'43'),false);
  assert.equal(identityEquals('42','4'),false);
  for (const value of [null,undefined,{id:42},[42],NaN]) assert.equal(identityEquals(value,String(value)),false);
});

test('agents cannot republish an identity; only the operator publication sets the head', async t => {
  const root = await scratch(t);
  const backend = {async call() { return {content: [{type: 'text', text: 'ok'}]}; }, async close() {},
    async captureIdentity() {
      return {cookies: [{name: 'sid', value: 'fixture', domain: 'fixture.test', path: '/'}], origins: [], sessions: {}};
    }};
  const service = new BrowserService({backendFactory: async () => backend, log() {}});
  service.identities.env = {CYBER_AGENT_BROWSER_STATE_ROOT: root};
  service.identities.api = async () => ({status: 200, headers: {}, body: JSON.stringify({user: 'A'})});
  assert.equal(service.identities.republish, undefined);
  const published = await service.identities.publish(project, 'A', {url: policy.site + '/me', pointer: '/user', expected: 'A'}, backend);
  const epoch = (await service.dispatch({...grant, operation: 'claim'})).result.epoch;
  for (const args of [{republish_identity: {site: policy.site}}, {republish_identity: true}]) {
    const reply = await service.dispatch({...grant, operation: 'call', epoch, request_id: randomUUID(),
      arguments: {tool: 'browser', account: 'A', arguments: args}});
    assert.equal(reply.error.code, 'invalid_request');
  }
  const head = JSON.parse(await fs.readFile(path.join(service.identities.directory(project), service.identities.head(policy.site, 'A')), 'utf8'));
  assert.equal(head.version, published.version);
  assert.equal((await service.dispatch({...grant, operation: 'release', epoch})).ok, true);
  assert.equal((await service.close()).ok, true);
});

test('cookie header follows RFC 6265 domain, path, secure and expiry matching', async () => {
  const {cookieHeader} = await import('./identity-sessions.mjs');
  const jar = [
    {name: 'host', value: '1', domain: 'app.fixture.test', path: '/'},
    {name: 'wide', value: '2', domain: '.fixture.test', path: '/'},
    {name: 'deep', value: '3', domain: 'app.fixture.test', path: '/api'},
    {name: 'secure', value: '4', domain: 'app.fixture.test', path: '/', secure: true},
    {name: 'old', value: '5', domain: 'app.fixture.test', path: '/', expires: 1},
    {name: 'part', value: '6', domain: 'app.fixture.test', path: '/', partitionKey: 'https://x.test'},
    {name: 'other', value: '7', domain: 'other.test', path: '/'},
  ];
  assert.equal(cookieHeader(jar, 'https://app.fixture.test/api/v1'), 'deep=3; host=1; wide=2; secure=4');
  assert.equal(cookieHeader(jar, 'http://app.fixture.test/apiary'), 'host=1; wide=2');
  assert.equal(cookieHeader(jar, 'http://sub.app.fixture.test/'), 'wide=2');
});
test('gateway grants bind one Run identity version and are revoked on release', async t => {
  const root = await scratch(t);
  const service = new BrowserService({backendFactory: async () => ({}), log() {}});
  service.identities.env = {CYBER_AGENT_BROWSER_STATE_ROOT: root};
  const stored = {...snapshot, http_portable: true, authorization: 'Bearer fixture-token-value',
    state: {cookies: [{name: 'sid', value: 'fixture-session-value', domain: 'fixture.test', path: '/'}], origins: [], sessions: {}}};
  await service.identities.write(project, stored.version + '.json', stored);
  await service.identities.write(project, service.identities.head(policy.site, 'A'), {version: stored.version});
  let verified = 0;
  service.identities.api = async () => { verified++; return {status: 200, body: '{}'}; };
  const send = (args, g = grant) => service.dispatch({...g, operation: 'identity', request_id: randomUUID(),
    arguments: {policy, site: policy.site, account: 'A', version: stored.version, ...args}});
  const inject = args => service.dispatch({project_id: project, run_id: project + '/gateway/identity', attempt: 1,
    operation: 'identity_inject', arguments: args});
  // The browser service never sends a request for the Agent: the retired http action and
  // request-shaped arguments are refused, and no answer carries a credential.
  assert.equal((await send({action: 'http', url: policy.site + '/me'})).error.code, 'invalid_request');
  assert.equal((await send({action: 'list', url: policy.site + '/me'})).error.code, 'invalid_request');
  const listed = await send({action: 'list'});
  assert.equal(listed.ok, true, JSON.stringify(listed));
  for (const secret of ['fixture-session-value', 'fixture-token-value']) assert.equal(JSON.stringify(listed).includes(secret), false);
  const granted = await send({action: 'gateway_grant'});
  assert.equal(granted.ok, true, JSON.stringify(granted));
  assert.equal(verified, 1);
  assert.equal(granted.result.header, 'X-CyberAgent-Identity');
  assert.match(granted.result.value, /^cai_[A-Za-z0-9_-]{43}$/);
  assert.equal(JSON.stringify(granted).includes('fixture-session-value'), false);
  assert.equal(JSON.stringify(granted).includes('fixture-token-value'), false);
  const token = granted.result.value;
  const creds = await inject({token, url: policy.site + '/api/items?id=1'});
  assert.equal(creds.ok, true, JSON.stringify(creds));
  assert.deepEqual({cookie: creds.result.cookie, authorization: creds.result.authorization, run: creds.result.run_id, account: creds.result.account},
    {cookie: 'sid=fixture-session-value', authorization: 'Bearer fixture-token-value', run: grant.run_id, account: 'A'});
  assert.equal((await inject({token, url: 'https://other.test/'})).error.code, 'identity_scope');
  assert.equal((await inject({token: 'cai_' + 'x'.repeat(43), url: policy.site + '/'})).error.code, 'not_holder');
  assert.equal((await inject({token, url: policy.site + '/', extra: 1})).error.code, 'invalid_request');
  const other = 'proj_' + 'e'.repeat(32);
  assert.equal((await service.dispatch({project_id: other, run_id: other + '/gateway/identity', attempt: 1,
    operation: 'identity_inject', arguments: {token, url: policy.site + '/'}})).error.code, 'project_mismatch');
  assert.equal((await send({action: 'gateway_grant', account: 'anonymous', version: undefined})).error.code, 'invalid_request');
  // A newer publication makes the granted version stale.
  const newer = {...stored, version: randomUUID()};
  await service.identities.write(project, newer.version + '.json', newer);
  await service.identities.write(project, service.identities.head(policy.site, 'A'), {version: newer.version});
  assert.equal((await inject({token, url: policy.site + '/'})).error.code, 'identity_stale');
  await service.identities.write(project, service.identities.head(policy.site, 'A'), {version: stored.version});
  assert.equal((await inject({token, url: policy.site + '/'})).ok, true);
  assert.equal((await service.dispatch({...grant, operation: 'identity_release'})).ok, true);
  assert.equal((await inject({token, url: policy.site + '/'})).error.code, 'not_holder');
  assert.equal(service.identities.gatewayGrants.size, 0);
  assert.equal((await service.close()).ok, true);
});

test('multi-origin policy scopes list, gateway_grant and single-account access; role drop triggers identity_degraded', async t => {
  assert.equal(isReadOnlyGraphQL('query { me { id role } }'), true);
  assert.equal(isReadOnlyGraphQL('mutation { updateUserRole(id: "1") { id } }'), false);
  assert.equal(isReadOnlyGraphQL('# mutation\nquery { user(tag: "mutation") { id } }'), true);

  const gql = validateBaseline({
    kind: 'graphql_post', url: 'https://app.fixture.test/v1/graphql',
    query: 'query { me { id role } }', pointer: '/data/me/id', expected: 'u1',
    role_pointer: '/data/me/role', expected_role: 'owner',
  });
  assert.equal(evaluateBaseline(200, JSON.stringify({data: {me: {id: 'u1', role: 'owner'}}}), gql.baseline), 'ok');
  assert.equal(evaluateBaseline(200, JSON.stringify({data: {me: {id: 'u1', role: 'member'}}}), gql.baseline), 'degraded');
  assert.equal(evaluateBaseline(200, JSON.stringify({data: {me: {id: 'u2', role: 'owner'}}}), gql.baseline), 'unverified');

  const html = validateBaseline({
    kind: 'html_text', url: 'https://auth.fixture.test/profile',
    expected: 'alice@fixture.test', expected_role: 'Organization Owner',
  });
  assert.equal(evaluateBaseline(200, '<h1>alice@fixture.test</h1><span>Organization Owner</span>', html.baseline), 'ok');
  assert.equal(evaluateBaseline(200, '<h1>alice@fixture.test</h1><span>Billing Member</span>', html.baseline), 'degraded');
  assert.equal(evaluateBaseline(302, '<h1>alice@fixture.test</h1><span>Organization Owner</span>', html.baseline), 'unverified');
  assert.throws(() => validateBaseline({kind: 'graphql_post', url: 'https://app.fixture.test/graphql', query: 'mutation { x }', pointer: '/x', expected: '1'}));

  const root = await scratch(t);
  const service = new BrowserService({backendFactory: async () => ({}), log() {}});
  service.identities.env = {CYBER_AGENT_BROWSER_STATE_ROOT: root};
  const authSite = 'https://auth.fixture.test';
  const multiPolicy = {site: policy.site, sites: [policy.site, authSite], accounts: ['A']};
  const snapAppA = {...snapshot, version: randomUUID(), http_portable: true, state: {cookies: [{name: 's', value: 'appA', domain: 'fixture.test', path: '/'}], origins: [], sessions: {}}};
  const snapAuthA = {...snapshot, site: authSite, version: randomUUID(), http_portable: true, baseline: html.baseline, state: {cookies: [{name: 's', value: 'authA', domain: 'auth.fixture.test', path: '/'}], origins: [], sessions: {}}};
  const snapAuthB = {...snapAuthA, account: 'B', version: randomUUID(), state: {cookies: [{name: 's', value: 'authB', domain: 'auth.fixture.test', path: '/'}], origins: [], sessions: {}}};
  for (const s of [snapAppA, snapAuthA, snapAuthB]) {
    await service.identities.write(project, s.version + '.json', s);
    await service.identities.write(project, service.identities.head(s.site, s.account), {version: s.version});
  }
  const send = args => service.dispatch({...grant, operation: 'identity', request_id: randomUUID(), arguments: {policy: multiPolicy, ...args}});
  const listed = await send({action: 'list'});
  assert.equal(listed.ok, true);
  assert.deepEqual(listed.result.sessions.map(s => [s.site, s.account]), [[policy.site, 'A'], [authSite, 'A']]);
  assert.equal((await send({action: 'gateway_grant', site: authSite, account: 'B', version: snapAuthB.version})).error.code, 'invalid_request');
  assert.equal((await send({action: 'gateway_grant', site: 'https://unlisted.fixture.test', account: 'A', version: snapAppA.version})).error.code, 'identity_scope');

  service.identities.api = async () => { throw new BrowserServiceError('identity_degraded'); };
  assert.equal((await send({action: 'gateway_grant', site: authSite, account: 'A', version: snapAuthA.version})).error.code, 'identity_degraded');
  await service.close();
});
