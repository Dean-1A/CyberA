import assert from 'node:assert/strict';
import {test} from 'node:test';
import {captureHumanFrame, guardedSDK, leaseAdapter, humanCode} from './browser-service-backend.mjs';

function fakeSDK() {
  return {
    _workerGeneration: 0, _process: null, _closed: false, calls: [],
    async _start() {
      if (this.restartAtStart) { this._process = null; this.restartAtStart = false; }
      if (!this._process) { this._workerGeneration++; this._process = {exitCode: null, signalCode: null}; }
    },
    async run(code, options) {
      await this._start();
      this.calls.push(code);
      if (code === 'first-action-timeout') {
        this._process = null;
        // BetterWright 2.9.0 removes restartWorker and does not expose the
        // worker's BW_TIMEOUT code on this envelope.
        return {ok: false, error: `Playwright code timed out after ${options.timeout * 1000}ms`};
      }
      return {ok: true, result: code};
    },
  };
}

test('every SDK run is fenced before native autoScreenshot can restart a timed-out first action', async () => {
  const sdk = fakeSDK(); const guard = guardedSDK(sdk, 'project-main');
  await assert.rejects((async () => {
    await guard.facade.run('first-action-timeout');
    await guard.facade.run('native-auto-screenshot');
  })(), e => e.code === 'sdk_snippet_timeout' && e.sdk_phase === 'tool_run' && e.sdk_timeout_ms === 35_000);
  assert.deepEqual(sdk.calls, ['return {ready:true};', 'first-action-timeout']);
  assert.equal(sdk._workerGeneration, 1);
  await assert.rejects(guard.run('later-action'), e => e.code === 'sdk_generation_lost');
  assert.equal(sdk._workerGeneration, 1);
});

test('a replacement generation at the SDK start boundary cannot receive action code', async () => {
  const sdk = fakeSDK(); const guard = guardedSDK(sdk, 'project-main');
  await guard.prime(); sdk.restartAtStart = true;
  await assert.rejects(guard.run('must-not-execute'), e => e.code === 'sdk_generation_lost');
  assert.deepEqual(sdk.calls, ['return {ready:true};']);
});

test('a failed native follow-up carries its own phase and remaining snippet timeout', async () => {
  const sdk = fakeSDK();
  let elapsed = 0;
  const guard = guardedSDK(sdk, 'fixture', () => elapsed);
  await guard.withinBudget(45_000, async () => {
    assert.equal((await guard.run('first-action')).ok, true);
    elapsed += 19_000;
    await assert.rejects(guard.run('first-action-timeout'), e => e.code === 'sdk_snippet_timeout'
      && e.sdk_phase === 'followup_run' && e.sdk_timeout_ms === 16_000);
  });
});

test('guard only recognizes fixed SDK deadlines on a lost worker', async () => {
  for (const [error, restart, code] of [
    ['Execution timed out after 15s; the worker was restarted.', true, 'sdk_response_timeout'],
    ['Playwright code timed out after 15000ms; secret-cookie', true, 'sdk_generation_lost'],
    ['Playwright code timed out after 15000ms', false, null],
  ]) {
    const sdk = fakeSDK();
    const raw = sdk.run.bind(sdk);
    sdk.run = async (snippet, options) => {
      if (snippet !== 'action') return raw(snippet, options);
      if (restart) sdk._process = null;
      return {ok: false, error};
    };
    const guard = guardedSDK(sdk, 'fixture');
    const run = guard.run('action', {timeout: 15});
    if (code) await assert.rejects(run, e => e.code === code && !e.message.includes('secret-cookie'));
    else assert.deepEqual(await run, {ok: false, error});
  }
});

test('cold prime, action and native observation share one budget including earlier browser service work', async () => {
  const sdk = fakeSDK();
  const raw = sdk.run.bind(sdk);
  const timeouts = [];
  let elapsed = 0;
  sdk.run = async (snippet, options) => {
    timeouts.push(options.timeout);
    elapsed += snippet === 'action' ? 17_000 : 6_000;
    return raw(snippet, options);
  };
  const guard = guardedSDK(sdk, 'fixture', () => elapsed);
  await guard.withinBudget(37_000, async () => {
    assert.equal((await guard.run('action')).ok, true);
    assert.match((await guard.run('native-observation')).error, /budget exhausted/);
  });
  assert.deepEqual(sdk.calls, ['return {ready:true};', 'action']);
  assert.deepEqual(timeouts, [15, 21]);
  await guard.withinBudget(45_000, () => guard.run('next'));
  assert.deepEqual(timeouts, [15, 21, 35]);
});

test('native failures and pinned pre-action rejections produce failed Pi tool results', async () => {
  const nativeFailure = {content: [{type: 'text', text: 'unsupported page.on event'}],
    details: {ok: false, error: 'unsupported page.on event'}};
  const reason = 'Browser step budget (12) is exhausted. Provide the best final answer from collected evidence.';
  const factory = () => pi => {
    pi.registerTool({name: 'browser', execute: async () => nativeFailure});
    pi.registerTool({name: 'browser_evidence', execute: async () => { throw new Error(reason); }});
  };
  const adapter = leaseAdapter(factory, {}, 'fixture');
  assert.deepEqual(await adapter.call('browser', {}, 'bad-event'), {...nativeFailure, isError: true});
  const exhausted = await adapter.call('browser_evidence', {}, 'budget');
  assert.equal(exhausted.isError, true);
  assert.equal(exhausted.details.error, reason);
});

test('lease release rebuilds native checklist/step state without closing browser or deleting originals', async () => {
  const originals = ['project-original-proof.png']; let factories = 0, cleanups = 0, browserClosed = 0;
  const browser = {vault: false, close() { browserClosed++; }};
  const factory = options => pi => {
    factories++;
    let initialized = false, steps = 0;
    pi.registerTool({name: 'browser', execute: async () => ({details: {step: ++steps}})});
    pi.registerTool({name: 'browser_evidence', execute: async () => {
      if (initialized) throw new Error('pending checklist');
      initialized = true; return {pending: true};
    }});
    pi.on('session_shutdown', async () => {
      assert.equal(options.closeBrowserOnShutdown, false);
      assert.equal(options.browser, browser);
      cleanups++; // Temporary Pi proof copies only, not the project originals.
    });
  };
  const adapter = leaseAdapter(factory, browser, 'project-main');
  await adapter.call('browser_evidence', {operation: 'initialize'}, 'a');
  assert.equal((await adapter.call('browser', {}, 'a-read')).details.step, 1);
  await adapter.release();
  assert.deepEqual(await adapter.call('browser_evidence', {operation: 'initialize'}, 'b'), {pending: true});
  assert.equal((await adapter.call('browser', {}, 'b-read')).details.step, 1);
  assert.equal(factories, 2); assert.equal(cleanups, 1); assert.equal(browserClosed, 0);
  assert.deepEqual(originals, ['project-original-proof.png']);
});

test('human frames capture the current viewport directly without waiting for page fonts', async () => {
  const calls = [];
  const data = Buffer.from('89504e470d0a1a0a', 'hex').toString('base64');
  const cdp = {
    async send(method, params) { calls.push([method, params]); return {data}; },
    async detach() { calls.push(['detach']); },
  };
  const page = {
    context: () => ({newCDPSession: async target => { assert.equal(target, page); return cdp; }}),
    viewportSize: () => ({width: 1440, height: 900}),
  };
  assert.deepEqual(await captureHumanFrame(page), {image: data, mimeType: 'image/png'});
  assert.deepEqual(calls, [
    ['Page.captureScreenshot', {format: 'png', fromSurface: true, captureBeyondViewport: false,
      clip: {x: 0, y: 0, width: 1440, height: 900, scale: 1}}],
    ['detach'],
  ]);
});

test('frame timeout detaches the reader and the next frame can succeed', async () => {
  let attempts = 0, detached = 0;
  const page = {
    context: () => ({newCDPSession: async () => ({
      send: () => ++attempts === 1 ? new Promise(() => {}) : Promise.resolve({data: 'cG5n'}),
      detach: async () => { detached++; },
    })}),
    viewportSize: () => null,
  };
  await assert.rejects(captureHumanFrame(page, 10), e => e.code === 'frame_unavailable');
  assert.equal(detached, 1);
  assert.deepEqual(await captureHumanFrame(page), {image: 'cG5n', mimeType: 'image/png'});
  assert.equal(detached, 2);
});

test('a late CDP attachment is detached after the frame deadline', async () => {
  let connect, detached = 0;
  const page = {context: () => ({newCDPSession: () => new Promise(resolve => { connect = resolve; })})};
  await assert.rejects(captureHumanFrame(page, 10), e => e.code === 'frame_unavailable');
  connect({detach: async () => { detached++; }, send: () => assert.fail('expired reader must not capture')});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(detached, 1);
});

test('empty, failed and oversized frames remain bounded and close their CDP session', async () => {
  for (const [result, code] of [[{}, 'frame_unavailable'], [new Error('capture failed'), 'frame_unavailable'],
    [{data: Buffer.alloc(2_500_001).toString('base64')}, 'message_too_large']]) {
    let detached = false;
    const page = {
      context: () => ({newCDPSession: async () => ({
        async send() { if (result instanceof Error) throw result; return result; },
        async detach() { detached = true; },
      })}),
      viewportSize: () => null,
    };
    await assert.rejects(captureHumanFrame(page), e => e.code === code);
    assert.equal(detached, true);
  }
});

test('private account filling is origin-bound data, without secret results',async()=>{
  const {privateFillCode}=await import('./browser-service-backend.mjs');
  const calls=[];
  const secret='invented-value-";throw Error(1)//';
  const run=async(site,code)=>Function('page','return (async()=>{'+code+'})()')({
    url:()=>site,locator:selector=>{let entered;return {count:async()=>1,fill:async value=>{entered=value;calls.push({selector,value});},inputValue:async()=>entered};},
  });
  const code=privateFillCode({site:'https://app.test',selector:'#phone',value:secret});
  assert.deepEqual(await run('https://app.test/login',code),{performed:true});
  assert.deepEqual(calls,[{selector:'#phone',value:secret}]);
  await assert.rejects(run('https://unrelated.test/login',code),/site changed/);
  assert.equal(calls.length,1);
  // Codes are typed by the operator in takeover; there is no code-fill human action.
  assert.throws(()=>humanCode({action:'verification_code',site:'https://app.test',selector:'#otp',text:'123456'}),e=>e.code==='invalid_request');
  assert.throws(()=>humanCode({action:'verification_code',text:'123456'}),e=>e.code==='unsupported_operation');
});

test('a failed checkpoint save keeps the action result and only logs a diagnostic',async()=>{
  const {saveCheckpoint}=await import('./browser-service-backend.mjs');
  const events=[];
  const page={};
  await saveCheckpoint({checkpoint:async()=>{throw Error('disk full');}},page,event=>events.push(event),{project_id:'proj_x',account:'B'});
  assert.deepEqual(events,[{event:'browser_service_checkpoint_failed',project_id:'proj_x',account:'B'}]);
  let saved;
  await saveCheckpoint({checkpoint:async value=>{saved=value;}},page,()=>{throw Error('unexpected log');},{});
  assert.equal(saved,page);
  // A broken logger cannot turn a failed save into a failed action.
  await saveCheckpoint({checkpoint:async()=>{throw Error('x');}},page,()=>{throw Error('log down');},{});
});

test('release reclaims blank and popup tabs, caps the rest and keeps the selected tab',async()=>{
  const {reclaimTabs}=await import('./browser-service-backend.mjs');
  const tab=(url,{popup=false}={})=>{const page={url:()=>url,closed:false,isClosed(){return this.closed;},
    opener:async()=>popup?{}:null,close:async()=>{page.closed=true;}};return page;};
  const main=tab('https://app.test/home'), blank=tab('about:blank'), popup=tab('https://sso.test/callback',{popup:true});
  const selectedPopup=tab('https://app.test/oauth',{popup:true});
  assert.equal(await reclaimTabs([main,blank,popup,selectedPopup],selectedPopup),2);
  assert.deepEqual([main,blank,popup,selectedPopup].map(page=>page.closed),[false,true,true,false]);
  // Never closes every tab; with no selection the newest open tab stays.
  const lone=tab('about:blank');
  assert.equal(await reclaimTabs([lone],null),0);
  assert.equal(lone.closed,false);
  // Real tabs beyond the cap: the oldest non-selected ones close.
  const many=Array.from({length:10},(_,i)=>tab('https://app.test/'+i));
  assert.equal(await reclaimTabs(many,many[0],8),2);
  assert.deepEqual(many.map(page=>page.closed),[false,true,true,false,false,false,false,false,false,false]);
});
