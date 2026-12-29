import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import managedBrowser, { runtimeIdentity, acquireProfileLock } from '/opt/cyberagent-browser/extension.mjs';

const run = suffix => `proj_${suffix.repeat(32)}/g001/execute/i001`;
test('state path stable across runs and isolated across projects', () => {
 const a=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a')});
 const next=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a').replace('i001','i002')});
 const b=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('b')});
 assert.equal(a.home,next.home);
 assert.notEqual(a.home,b.home);
 assert.deepEqual(a.chromiumArgs,[]);
 assert.equal(a.headless,true);
 const desktop=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),CYBER_AGENT_BROWSER_LOCALE:'zh-CN',CYBER_AGENT_BROWSER_TIMEZONE:'Asia/Shanghai'});
 assert.equal(desktop.headless,true);
 assert.equal(desktop.locale,'zh-CN');
 assert.equal(desktop.timezoneId,'Asia/Shanghai');
 const native=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),CYBER_AGENT_BROWSER_LAUNCH_MODE:'desktop'});
 assert.equal(native.launchMode,'desktop');
 assert.equal(native.headless,false);
 assert.throws(()=>runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),CYBER_AGENT_BROWSER_LAUNCH_MODE:'unknown'}));
 for (const value of ['true','false']) assert.throws(()=>runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),CYBER_AGENT_BROWSER_HEADLESS:value}),/was removed/);
 assert.throws(()=>runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),CYBER_AGENT_BROWSER_TIMEZONE:'invalid-zone'}));
 const proxied=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),CYBER_AGENT_BROWSER_PROXY_URL:'http://user:pass@proxy.example.test:15818'});
 assert.deepEqual(proxied.chromiumArgs,[]);
 assert.equal(proxied.upstreamProxy,undefined);
 // The Dispatcher-injected recording gateway is the only proxy source.
 const recorded=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),HTTPS_PROXY:'http://egress-gateway:18080'});
 assert.equal(recorded.upstreamProxy,'http://egress-gateway:18080');
 assert.deepEqual(recorded.chromiumArgs,[]);
 assert.throws(()=>runtimeIdentity({AGENT_DISPATCHER_RUN_ID:'../../etc'}));
 assert.throws(()=>runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run('a'),CYBER_AGENT_BROWSER_STATE_ROOT:'relative'}));
});
test('profile contention fails explicitly instead of using signed-out fallback', async () => {
 const home=await fs.mkdtemp(path.join(os.tmpdir(),'browser-lock-test-'));
 const release=await acquireProfileLock(home,'project-default');
 try {
  await assert.rejects(acquireProfileLock(home,'project-default'),/busy or unavailable/);
  const other=await acquireProfileLock(home,'another-account');
  await other();
 } finally { await release(); }
 const again=await acquireProfileLock(home,'project-default');
 await again();
 assert.equal((await fs.stat(home)).mode & 0o777,0o700);
});
test('disabled, planning, settlement do not register browser tools', () => {
 const old={...process.env};
 try {
  const pi={registerTool(){throw Error('unexpected tool registration');}};
  delete process.env.AGENT_DISPATCHER_BROWSER_ACCESS;
  process.env.AGENT_DISPATCHER_RUN_ID=run('a');
  managedBrowser(pi);
  process.env.AGENT_DISPATCHER_BROWSER_ACCESS='project';
  process.env.AGENT_DISPATCHER_RUN_ID=run('a').replace('/execute/','/decide/');
  managedBrowser(pi);
  process.env.AGENT_DISPATCHER_RUN_ID=run('a').replace('/execute/','/execute_conclude/');
  managedBrowser(pi);
  process.env.AGENT_DISPATCHER_RUN_ID=run('a');
  process.env.AGENT_DISPATCHER_GRAPH_ONLY='1';
  managedBrowser(pi);
 } finally {process.env=old;}
});
