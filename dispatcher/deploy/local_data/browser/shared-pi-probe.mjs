// Test extension loaded by the REAL Pi 1.4.0 CLI, never by a fake Pi host.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import managedBrowser from './extension.mjs';

if (process.env.CYBER_AGENT_BROWSER_FIXTURE !== '1') throw new Error('Explicit fixture opt-in required');
const mode = process.env.PI_SHARED_FIXTURE_MODE;
const resultFile = process.env.PI_SHARED_FIXTURE_RESULT;
const site = new URL(process.env.PI_SHARED_FIXTURE_SITE || '');
assert(['login', 'continue'].includes(mode));
assert.equal(site.hostname, '127.0.0.1');
assert(resultFile?.startsWith('/tmp/project-browser-pi-fixture-'));

export default async function sharedPiProbe(pi) {
  const tools = new Map();
  const registeredHooks = [];
  // Await the production ASYNC factory through the actual Pi extension loader.
  await managedBrowser(new Proxy(pi, {get(target, key) {
    if (key === 'registerTool') return tool => { tools.set(tool.name, tool); return target.registerTool(tool); };
    if (key === 'on') return (event, handler) => { registeredHooks.push(event); return target.on(event, handler); };
    return Reflect.get(target, key);
  }}));
  let report = {gate: 'real-pi-shared-client', mode, pid: process.pid, passed: false, shutdown_seen: false};
  pi.on('session_shutdown', async () => {
    report.shutdown_seen = true;
    await fs.writeFile(resultFile, JSON.stringify(report), {mode: 0o600});
  });
  pi.on('session_start', async (_event, ctx) => {
    try {
      const actualNames = pi.getAllTools().map(tool => tool.name);
      assert(actualNames.includes('browser'), 'real Pi tool registry contains browser');
      assert(actualNames.includes('browser_evidence'), 'real Pi tool registry contains browser_evidence');
      assert(!actualNames.includes('browser_account'), 'legacy image extension must not be loaded');
      assert(!registeredHooks.includes('session_shutdown'), 'shared client must not install browser teardown');
      const browser = tools.get('browser');
      assert(browser, 'shared production tool was registered');
      let callIndex = 0;
      let originalProof;
      const evidence = tools.get('browser_evidence');
      async function evidenceCall(args) {
        const response = await evidence.execute(`real-pi-${mode}-evidence-${++callIndex}`, args, new AbortController().signal, () => {}, ctx);
        assert.notEqual(response.isError, true, 'native evidence call succeeded');
        return response;
      }
      async function call(code, account) {
        const response = await browser.execute(`real-pi-${mode}-${++callIndex}`, {code, ...(account ? {account} : {})}, new AbortController().signal, () => {}, ctx);
        assert.equal(response.details?.ok, true, `service returned a successful native browser result (code=${response.details?.code || 'none'}, isError=${response.isError === true})`);
        assert(response.content.some(item => item.type === 'image' && item.data?.length > 100), 'real HTTP tool response carries vision data');
        return JSON.parse(response.content.find(item => item.type === 'text').text).result;
      }
      assert.deepEqual(browser.parameters.properties.account.enum, ['A', 'B']);
      assert.deepEqual(evidence.parameters.properties.account.enum, ['A', 'B']);
      if (mode === 'login') {
        assert.equal(await call(`await page.goto(${JSON.stringify(site.origin + '/account')}); return await page.title();`), 'Pi fixture login');
        assert.equal(await call('await page.getByLabel("Name").fill("fixture-user"); await page.getByRole("button",{name:"Sign in"}).click(); return await page.locator("h1").textContent();'), 'fixture-user');
        assert.equal(await call('await page.evaluate(() => {sessionStorage.setItem("fixture-flow","live-page-from-pi-a"); localStorage.setItem("fixture-project","saved-by-pi-a");}); return await page.title();'), 'Pi fixture account');
        await evidenceCall({operation: 'initialize', name: 'lease-proof', requirements: [
          {id: 'signed-in', description: 'The fixture account heading is visible'},
          {id: 'left-pending', description: 'This requirement is deliberately left pending'},
        ]});
        const proof = await evidenceCall({operation: 'prove', proofs: [{id: 'signed-in', evidence: 'The current page visibly displays the fixture-user heading, confirming the invented local account is signed in.'}]});
        assert.equal(proof.details.ok, true);
        const visit = 'await page.goto(' + JSON.stringify(site.origin + '/account') + '); return await page.title();';
        assert.equal(await call(visit, 'B'), 'Pi fixture login');
        assert.equal((await evidenceCall({operation:'list', account:'B'})).details.total, 0);
        assert.equal(await call('return await page.title();', 'A'), 'Pi fixture account');
        assert.equal(proof.details.evidenceChecklist.ready, false, 'A deliberately leaves an unfinished unaudited checklist');
        originalProof = proof.details.artifacts.find(item => item.kind === 'proof')?.originalPath;
        assert.equal(typeof originalProof, 'string', 'SDK retained proof references its project original');
      } else {
        assert.equal(await call('return await page.title();', 'B'), 'Pi fixture login');
        // Intentionally no initial navigation: this must be A's live page.
        assert.equal(await call('return await page.title();'), 'Pi fixture account');
        assert.equal((await evidenceCall({operation: 'list'})).details.total, 0, 'prior Run checklist does not leak into B');
        assert.equal((await evidenceCall({operation: 'initialize', name: 'lease-proof', requirements: [{id: 'b-task', description: 'New Run can initialize its own checklist'}]})).details.initialized, true);
        assert.equal(await call('return await page.evaluate(() => sessionStorage.getItem("fixture-flow"));'), 'live-page-from-pi-a');
        assert.equal(await call('return await page.evaluate(() => localStorage.getItem("fixture-project"));'), 'saved-by-pi-a');
        assert.equal(await call('await page.reload(); return await page.locator("h1").textContent();'), 'fixture-user');
      }
      report = {...report, passed: true, calls: callIndex, originalProof, tools: [...tools.keys()], browser_epoch: process.env.AGENT_DISPATCHER_BROWSER_EPOCH};
    } catch (error) {
      report = {...report, error: error.code || 'fixture_assertion', failed: String(error.message).slice(0, 300)};
      process.exitCode = 1;
    } finally {
      await fs.writeFile(resultFile, JSON.stringify(report), {mode: 0o600});
      ctx.shutdown();
    }
  });
}
