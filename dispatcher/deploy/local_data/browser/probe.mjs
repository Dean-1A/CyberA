// Offline compatibility gate against the exact worker's Node/Pi/Chromium.
import assert from 'node:assert/strict';
import http from 'node:http';
import { BetterWright } from '/opt/cyberagent-browser/node_modules/betterwright/dist/src/client.js';
import { createPiExtension } from '/opt/cyberagent-browser/node_modules/betterwright/dist/src/pi-extension.js';

const server = http.createServer((_req, res) => {
  res.setHeader('Content-Type', 'text/html');
  res.end(`<!doctype html><title>Browser probe</title><label>Test name<input aria-label="Test name"></label><button onclick="document.querySelector('output').textContent=document.querySelector('input').value">Save</button><output></output>`);
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/`;
const browserOptions = {
  home: '/tmp/betterwright-compatibility-probe',
  provider: { executablePath: '/opt/ms-playwright/chromium-1187/chrome-linux/chrome' },
  // Only for this --network none compatibility fixture; production sandbox
  // policy must be explicit and reviewed separately.
  chromiumArgs: ['--no-sandbox'],
  adBlock: false,
  vault: false,
  credentialCapture: false,
  headless: true,
  downloadPolicy: 'deny',
};
const tools = new Map();
const events = new Map();
const pi = {
  registerTool: t => tools.set(t.name, t),
  registerCommand: () => {},
  on: (name, fn) => events.set(name, fn),
};
let browser;
try {
  createPiExtension({ browserOptions, autoScreenshot: false })(pi);
  assert(tools.has('browser'));
  assert(!tools.has('browser_login'), 'must not shadow CyberAgent human-login tool');
  console.log(JSON.stringify({ registered: [...tools.keys()] }));
  browser = new BetterWright(browserOptions);
  let result = await browser.run(`await page.goto(${JSON.stringify(url)}); return await page.title();`);
  assert.equal(result.ok, true, result.error);
  assert.equal(result.result, 'Browser probe');
  result = await browser.run('await page.getByRole("textbox", {name:"Test name"}).fill("fixture-ok"); await page.getByRole("button", {name:"Save",exact:true}).click(); return await page.locator("output").textContent();');
  assert.equal(result.ok, true, result.error);
  assert.equal(result.result, 'fixture-ok');
  result = await browser.run('return await screenshot({name:"browser-probe"});');
  assert.equal(result.ok, true, result.error);
  assert(result.artifacts?.length, 'screenshot must create evidence');
  console.log(JSON.stringify({ gate: 'node22-arm64-playwright', navigation: true, fill: true, click: true, screenshot: true }));
} finally {
  if (browser) await browser.close();
  await new Promise(resolve => server.close(resolve));
}
