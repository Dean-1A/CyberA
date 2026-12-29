// Run only in a disposable --network none container. Every endpoint and all
// session data below are local fixtures; no real project or account is used.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import {BetterWright} from 'betterwright';
import {runtimeIdentity} from './browser-identity.mjs';
import {trustedTarget} from './trusted-state.mjs';

if (process.env.CYBER_AGENT_BROWSER_FIXTURE !== '1') throw new Error('Explicit isolated fixture opt-in required');
const home = await fs.mkdtemp('/tmp/browser-environment-');
let hits = 0, requests = 0;
const sockets = new Set();
const track = socket => { sockets.add(socket); socket.once('close', () => sockets.delete(socket)); return socket; };
const server = http.createServer((_req, res) => {
  requests++;
  res.setHeader('content-type', 'text/html');
  res.end('<title>Environment fixture</title><h1>fictional-user</h1>');
});
const gateway = http.createServer();
gateway.on('connect', (req, client, head) => {
  hits++;
  track(client);
  const address = new URL('http://' + req.url);
  const upstream = track(net.connect({host: address.hostname, port: Number(address.port)}, () => {
    client.write('HTTP/1.1 200 Connection established\r\n\r\n');
    if (head.length) upstream.write(head);
    client.pipe(upstream); upstream.pipe(client);
  }));
  upstream.on('error', () => client.destroy());
  client.on('error', () => upstream.destroy());
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
await new Promise(resolve => gateway.listen(0, '127.0.0.1', resolve));
const url = 'http://127.0.0.1:' + server.address().port;
const proxyUrl = 'http://127.0.0.1:' + gateway.address().port;
const identity = {...runtimeIdentity({...process.env,
  AGENT_DISPATCHER_RUN_ID: 'proj_' + 'e'.repeat(32) + '/g001/execute/fixture',
  CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX: 'disabled',
  CYBER_AGENT_BROWSER_LOCALE: 'zh-CN', CYBER_AGENT_BROWSER_TIMEZONE: 'Asia/Shanghai',
}), home};
let target, browser;
const open = () => {
  target = trustedTarget(identity);
  browser = new BetterWright({home, profile: identity.profile, hostTarget: target,
    headless: identity.headless, upstreamProxy: proxyUrl, vault: false, adBlock: false,
    credentialCapture: false, downloadPolicy: 'deny', parkBackgroundPages: false});
};
const run = async code => {
  const result = await browser.run(code, {timeout: 15, automaticUI: false});
  assert.equal(result.ok, true, result.error);
  return result.result;
};
try {
  open();
  assert.equal(await run('await page.goto(' + JSON.stringify(url) + '); return await page.title();'), 'Environment fixture');
  assert(hits > 0, 'host-owned browser bypassed the configured recording gateway');
  const fingerprint = await target.context().pages()[0].evaluate(() => ({
    ua: navigator.userAgent, language: navigator.language, webdriver: navigator.webdriver,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  }));
  assert.equal(fingerprint.language, 'zh-CN');
  assert.equal(fingerprint.timezone, 'Asia/Shanghai');
  assert.equal(fingerprint.ua.includes('HeadlessChrome'), identity.headless);
  assert.equal(fingerprint.webdriver, identity.launchMode !== 'desktop');
  const second = await target.context().newPage();
  await second.goto(url + '/second');
  await second.evaluate(() => sessionStorage.setItem('fixture', 'second-tab'));
  await target.checkpoint(second);
  await browser.close(); await target.close();
  open();
  await run('return true;');
  assert.equal(target.context().pages().length, 2, 'cold attach discarded restored tabs');
  const restored = target.context().pages()[1];
  assert.equal(restored.url(), 'about:blank', 'cold recovery must not replay navigation');
  await restored.goto(url + '/second');
  assert.equal(await restored.evaluate(() => sessionStorage.getItem('fixture')), 'second-tab');
  // A dead configured gateway must fail closed, even though the target remains
  // reachable in the same container. This catches silent direct fallback.
  for (const socket of sockets) socket.destroy();
  await new Promise(resolve => gateway.close(resolve));
  const before = requests;
  const result = await browser.run('await page.goto(' + JSON.stringify(url + '/must-not-connect') + '); return true;', {timeout: 5, automaticUI: false});
  assert.equal(result.ok, false, 'dead gateway silently fell back to direct access');
  assert.equal(requests, before, 'target received traffic after the gateway stopped');
  console.log(JSON.stringify({fixture: 'browser-environment', result: 'PASS',
    recordingGatewayConnects: hits, failClosed: true, restoredTabs: 2, launchMode:identity.launchMode, fingerprint}));
} finally {
  await browser?.close().catch(() => {}); await target?.close().catch(() => {});
  for (const socket of sockets) socket.destroy();
  server.closeAllConnections(); server.close(); gateway.close();
  await fs.rm(home, {recursive: true, force: true});
}
if (identity.launchMode === 'desktop' && !process.env.DISPLAY) {
  const failureHome = await fs.mkdtemp('/tmp/desktop-startup-failure-');
  const broken = trustedTarget({...identity, home:failureHome, executablePath:'/missing-desktop-browser'});
  try {
    await assert.rejects(broken.connect({proxyUrl}), error => error.code === 'backend_unavailable');
  } finally { await broken.close(); await fs.rm(failureHome,{recursive:true,force:true}); }
  for (const pid of await fs.readdir('/proc')) {
    if (!/^\d+$/.test(pid)) continue;
    const name = await fs.readFile('/proc/'+pid+'/comm','utf8').catch(()=> '');
    assert.notEqual(name.trim(), 'Xvfb', 'desktop close leaked its virtual display');
  }
}
