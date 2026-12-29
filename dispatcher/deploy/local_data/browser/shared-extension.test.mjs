import assert from 'node:assert/strict';
import {test} from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import {makeManagedBrowser} from './extension.mjs';
import {browserRequest, registerSharedBrowser, workerConnection} from './shared-extension.mjs';
import {humanCode} from './browser-service-backend.mjs';

const env = {AGENT_DISPATCHER_BROWSER_ACCESS: 'project',
  AGENT_DISPATCHER_RUN_ID: `proj_${'a'.repeat(32)}/g001/execute/i001`,
  AGENT_DISPATCHER_ATTEMPT: '1', AGENT_DISPATCHER_BROWSER_EPOCH: 'epoch-fixture',
  AGENT_DISPATCHER_WORKER_BASE_URL: 'http://dispatcher.test/v1/worker/run',
  AGENT_DISPATCHER_WORKER_TOKEN: 'invented-secret'};
const response = result => new Response(JSON.stringify({ok: true, result}), {headers: {'Content-Type': 'application/json'}});

test('absent, none, planning and Conclude load no browser code', async () => {
  let shared = 0;
  const deps = {shared: async () => { shared++; }};
  for (const override of [{AGENT_DISPATCHER_BROWSER_ACCESS: undefined}, {AGENT_DISPATCHER_BROWSER_ACCESS: 'none'},
    {AGENT_DISPATCHER_GRAPH_ONLY: '1'},
    {AGENT_DISPATCHER_RUN_ID: env.AGENT_DISPATCHER_RUN_ID.replace('/execute/', '/decide/')},
    {AGENT_DISPATCHER_RUN_ID: env.AGENT_DISPATCHER_RUN_ID.replace('/execute/', '/execute_conclude/')}]) {
    await makeManagedBrowser({...deps, env: {...env, ...override}})({});
  }
  assert.equal(shared, 0);
  await makeManagedBrowser({...deps, env})({}); assert.equal(shared, 1);
  for (const access of ['legacy', 'typo']) {
    await assert.rejects(makeManagedBrowser({...deps, env: {...env, AGENT_DISPATCHER_BROWSER_ACCESS: access}})({}), /Unsupported/);
  }
});

test('shared tools use native definitions but only HTTP execution, with no shutdown hook', async () => {
  let originalExecuted = 0; const registered = new Map(), hooks = new Map();
  const nativeFactory = options => pi => {
    assert.equal(options.browser.vault, false);
    assert.equal(options.closeBrowserOnShutdown, false);
    for (const name of ['browser', 'browser_evidence', 'browser_visibility', 'browser_account']) {
      pi.registerTool({name, description: 'native', parameters: {type: 'object', required: [name === 'browser' ? 'code' : 'operation']}, execute() { originalExecuted++; throw Error('must not execute locally'); }});
    }
    pi.on('session_shutdown', () => { throw Error('must not forward'); });
    pi.on('before_agent_start', e => ({systemPrompt: e.systemPrompt + '\nnative rules'}));
  };
  let sent;
  await registerSharedBrowser({registerTool: t => registered.set(t.name, t), on: (n, f) => hooks.set(n, f)}, {
    env, createPiExtension: nativeFactory,
    fetchImpl: async (url, options) => { sent = {url, ...options}; return response({content: [{type: 'text', text: 'from service'}], details: {ok: true}}); },
  });
  assert.deepEqual([...registered.keys()], ['browser', 'browser_evidence']);
  const value = await registered.get('browser').execute('native-call|uuid', {code: 'return 1'});
  assert.equal(value.content[0].text, 'from service');
  assert.equal(originalExecuted, 0); assert(!hooks.has('session_shutdown'));
  assert.equal(sent.url, env.AGENT_DISPATCHER_WORKER_BASE_URL + '/browser');
  assert.equal(sent.redirect, 'error'); assert.equal(sent.headers.Authorization, 'Bearer invented-secret');
  const payload = JSON.parse(sent.body);
  assert.equal(payload.epoch, env.AGENT_DISPATCHER_BROWSER_EPOCH);
  assert.equal(payload.attempt, 1); assert.equal(payload.operation, 'call');
  assert.deepEqual(payload.arguments, {tool: 'browser', arguments: {code: 'return 1'}});
  assert(!sent.body.includes('invented-secret')); assert(!('project_id' in payload));
  assert(hooks.get('before_agent_start')({systemPrompt: 'base'}).systemPrompt.includes('existing page'));
  const browser = registered.get('browser');
  assert.deepEqual(browser.parameters.required, []);
  assert.deepEqual(registered.get('browser_evidence').parameters.required, ['operation']);
  assert.deepEqual(browser.parameters.properties.observe.enum, [true]);
  assert.deepEqual(browser.parameters.properties.fill_account.required, ['site', 'selector', 'field']);
  assert.deepEqual(browser.parameters.properties.fill_account.properties.field.enum, ['phone', 'email', 'password']);
  assert(!/registration_password|purpose/.test(browser.description));
  await browser.execute('observe', {observe: true, account: 'B'});
  assert.deepEqual(JSON.parse(sent.body).arguments, {tool: 'browser', account: 'B', arguments: {observe: true}});
  for (const args of [{}, {observe: false}, {observe: true, code: 'return 1'}, {observe: true, note: 'mixed'}]) {
    const rejected = await browser.execute('bad', args);
    assert.equal(rejected.isError, true);
    assert.equal(rejected.details.code, 'invalid_request');
  }
});

test('tool request identity is stable, does not retry, and never echoes transport secrets', async () => {
  const c = workerConnection(env); const ids = [];
  const fetchImpl = async (_url, options) => { ids.push(JSON.parse(options.body).request_id); return response({value: 'ok'}); };
  await browserRequest(c, 'browser', {code: 'return 1'}, 'same', {fetchImpl});
  await browserRequest(c, 'browser', {code: 'return 1'}, 'same', {fetchImpl});
  assert.equal(ids[0], ids[1]);
  let attempts = 0;
  await assert.rejects(browserRequest(c, 'browser', {code: 'return 1'}, 'timeout', {fetchImpl: async () => { attempts++; throw Error('invented-secret'); }}), e => e.code === 'transport_error' && !e.message.includes('invented-secret'));
  assert.equal(attempts, 1);
});

test('HTTP 409 detail codes preserve human-control rejection without echoing prose', async () => {
  const c = workerConnection(env);
  let calls = 0;
  await assert.rejects(browserRequest(c, 'browser', {observe: true}, 'human-wait', {fetchImpl: async () => {
    calls++;
    return new Response(JSON.stringify({detail: 'human_control'}), {status: 409});
  }}), e => e.code === 'human_control' && e.message === 'The browser is controlled by the operator; wait for handback.');
  assert.equal(calls, 1);
});

test('shared HTTP deadline is not reported as an SDK timeout and does not resend the request', async () => {
  let calls = 0;
  await assert.rejects(browserRequest(workerConnection(env), 'browser', {code: 'return 1'}, 'http-deadline', {
    timeoutMs: 10, fetchImpl: async (_url, {signal}) => {
      calls++;
      await delay(2000, undefined, {signal});
      assert.fail('expected HTTP deadline');
    },
  }), e => e.code === 'http_response_timeout');
  assert.equal(calls, 1);
});

test('unknown HTTP error codes, inherited names and arbitrary detail text stay generic', async () => {
  const c = workerConnection(env);
  for (const [detail, code] of [['future_unknown_code', 'result_unknown'], ['constructor', 'result_unknown'],
    ['<html>invented-secret</html>', 'transport_error'], [{message: 'invented-secret'}, 'transport_error']]) {
    await assert.rejects(browserRequest(c, 'browser', {observe: true}, 'bad-detail', {
      fetchImpl: async () => new Response(JSON.stringify({detail}), {status: 409}),
    }), e => e.code === code && !e.message.includes('invented-secret') && !e.message.includes('function Object'));
  }
  await assert.rejects(browserRequest(c, 'browser', {observe: true}, 'html', {
    fetchImpl: async () => new Response('<html>invented-secret</html>', {status: 502}),
  }), e => !e.message.includes('invented-secret'));
});

test('invalid worker identity or embedded URL credentials never reach transport', () => {
  assert.throws(() => workerConnection({...env, AGENT_DISPATCHER_BROWSER_EPOCH: ''}));
  assert.throws(() => workerConnection({...env, AGENT_DISPATCHER_ATTEMPT: '0'}));
  assert.throws(() => workerConnection({...env, AGENT_DISPATCHER_WORKER_BASE_URL: 'http://user:secret@host/'}));
});

test('human operations are bounded and string input is data, not executable code', () => {
  const value = '"; throw new Error("injected"); //';
  assert.equal(humanCode({action: 'type', text: value}), `await page.keyboard.insertText(${JSON.stringify(value)}); return {performed:true};`);
  assert.throws(() => humanCode({action: 'click', x: -1, y: 2}));
  assert.throws(() => humanCode({action: 'press', text: 'malformed-key'}));
  assert.throws(() => humanCode({action: 'navigate', url: 'http://external.invalid'}));
  assert.throws(() => humanCode({action: 'type', text: 'x'.repeat(2001)}));
});

test('contact fill sends only a reference and rejects mixing with executable code',async()=>{
  let sent;
  const connection=workerConnection(env);
  const fill={site:'https://app.test',selector:'#phone',field:'phone'};
  const result=await browserRequest(connection,'browser',{fill_account:fill},'private-fill',{
    fetchImpl:async(_url,options)=>{sent=JSON.parse(options.body);return response({filled:true});},
  });
  assert.deepEqual(sent.arguments.arguments,{fill_account:fill});
  assert.equal(JSON.stringify(sent).includes('value'),false);
  assert.equal(result.details.filled,true);
  await assert.rejects(browserRequest(connection,'browser',{fill_account:fill,code:'return 1'},'mixed'));
});
test('contact fill never registers an account',async()=>{
  let sent=false;
  const connection=workerConnection(env);
  const site='https://app.test';
  for (const fill of [{site,selector:'#p',field:'registration_password'},{site,selector:'#p',field:'phone',purpose:'register'},{site,selector:'#p',field:'phone',purpose:'login'}]) {
    await assert.rejects(browserRequest(connection,'browser',{fill_account:fill},'register',{fetchImpl:async()=>{sent=true;return response({});}}));
  }
  assert.equal(sent,false);
});
test('workers can no longer request an identity republish',async()=>{
  let sent=false;
  const connection=workerConnection(env);
  const site='https://app.test';
  for (const args of [{republish_identity:{site}},{account:'B',republish_identity:{site}},{republish_identity:true}]) {
    await assert.rejects(browserRequest(connection,'browser',args,'republish',{fetchImpl:async()=>{sent=true;return response({});}}));
  }
  assert.equal(sent,false);
});
