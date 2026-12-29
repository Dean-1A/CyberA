import {trustedTarget} from './trusted-state.mjs';
import fs from 'node:fs/promises';
import {AsyncLocalStorage} from 'node:async_hooks';
import path from 'node:path';
import {runtimeIdentity, acquireProfileLock} from './browser-identity.mjs';
import {nativeTools} from './native-tools.mjs';
import {CALL_TIMEOUT_MS, deadline, BrowserServiceError} from './browser-service-protocol.mjs';

// 2.9.0's client watchdog allows five seconds beyond the snippet and its
// worker close allows five more. All SDK runs in a native tool share the rest.
const SDK_OVERHEAD_MS = 10_000;
const SDK_SNIPPET_SECONDS = 35;
const KEYS = new Set(['Enter', 'Tab', 'Backspace', 'Escape', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'ControlOrMeta+A', 'PageUp', 'PageDown', 'Delete', 'Home', 'End']);
const HUMAN_VIEWPORT = 'const viewport = page.viewportSize(); if (viewport?.width !== 1440 || viewport?.height !== 900) await page.setViewportSize({width:1440,height:900});';
const coordinate = value => {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 4000) throw new BrowserServiceError('invalid_request');
  return value;
};
// One origin-bound filler for private account values. The value is data in the
// snippet, never model text.
function fillCode({site, selector, value, label, verify = false}) {
  let origin;
  try { origin = new URL(site).origin; } catch { throw new BrowserServiceError('invalid_request'); }
  if (origin !== site || !/^https?:/.test(site) || typeof selector !== 'string' || !selector || selector.length > 512
      || typeof value !== 'string' || !value || value.length > 512) throw new BrowserServiceError('invalid_request');
  const check = `if (new URL(page.url()).origin !== ${JSON.stringify(site)}) throw new Error('${label} site changed');`;
  return `${check}
    const inputs=page.locator(${JSON.stringify(selector)}); const count=await inputs.count();
    if (count===1) {
      await inputs.fill(${JSON.stringify(value)}, {timeout:10000});
      ${verify ? `if (await inputs.inputValue() !== ${JSON.stringify(value)}) throw new Error('${label} input changed or was truncated');` : ''}
    } else throw new Error('Ambiguous ${label.toLowerCase()} input');
    return {performed:true};`;
}

export function privateFillCode({site, selector, value}) {
  return fillCode({site, selector, value, label: 'Account', verify: true});
}

export function humanCode(args) {
  if (Object.keys(args).some(k => !['action', 'x', 'y', 'end_x', 'end_y', 'text', 'delta'].includes(k))) throw new BrowserServiceError('invalid_request');
  const text = args.text ?? '';
  if (typeof text !== 'string' || text.length > 2000) throw new BrowserServiceError('invalid_request');
  switch (args.action) {
    case 'navigate': {
      let url;
      try { url = new URL(text); } catch { throw new BrowserServiceError('invalid_request'); }
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new BrowserServiceError('invalid_request');
      return "await page.goto(" + JSON.stringify(url.href) + ", {waitUntil:'domcontentloaded',timeout:10000}); return {performed:true};";
    }
    case 'click': return `await page.mouse.click(${coordinate(args.x)},${coordinate(args.y)}); return {performed:true};`;
    case 'drag': return `await page.mouse.move(${coordinate(args.x)},${coordinate(args.y)}); await page.mouse.down(); try {await page.mouse.move(${coordinate(args.end_x)},${coordinate(args.end_y)},{steps:12});} finally {await page.mouse.up();} return {performed:true};`;
    case 'type': return `await page.keyboard.insertText(${JSON.stringify(text)}); return {performed:true};`;
    case 'press':
      if (!KEYS.has(text)) throw new BrowserServiceError('invalid_request');
      return `await page.keyboard.press(${JSON.stringify(text)}); return {performed:true};`;
    case 'scroll':
      if (typeof args.delta !== 'number' || !Number.isFinite(args.delta) || Math.abs(args.delta) > 20000) throw new BrowserServiceError('invalid_request');
      return `await page.mouse.wheel(0,${args.delta}); return {performed:true};`;
    default: throw new BrowserServiceError('unsupported_operation');
  }
}

// Read the current surface directly. Evidence screenshots wait for fonts and
// run inside the SDK's snippet deadline, which can terminate its worker.
export async function captureHumanFrame(page, timeoutMs = 5000) {
  let expired = false;
  const connection = Promise.resolve().then(() => page.context().newCDPSession(page)).then(async cdp => {
    if (expired) {
      await cdp.detach().catch(() => {});
      throw new BrowserServiceError('frame_unavailable');
    }
    return cdp;
  });
  let cdp;
  try {
    return await deadline((async () => {
      cdp = await connection;
      const viewport = page.viewportSize() || {width: 1440, height: 900};
      const {data} = await cdp.send('Page.captureScreenshot', {
        format: 'png', fromSurface: true, captureBeyondViewport: false,
        clip: {x: 0, y: 0, ...viewport, scale: 1},
      });
      if (!data) throw new BrowserServiceError('frame_unavailable');
      if (Buffer.byteLength(data, 'base64') > 2_500_000) throw new BrowserServiceError('message_too_large');
      return {image: data, mimeType: 'image/png'};
    })(), timeoutMs, 'frame_unavailable');
  } catch (error) {
    throw error instanceof BrowserServiceError ? error : new BrowserServiceError('frame_unavailable');
  } finally {
    expired = true;
    if (cdp) await deadline(cdp.detach(), 1000, 'frame_unavailable').catch(() => {});
  }
}

// Fence EVERY SDK run (including native auto-screenshots), not just a whole tool.
// The harmless prime pins the generation before any model/human action is sent.
export function guardedSDK(browser, session, now = () => performance.now()) {
  const rawRun = browser.run.bind(browser);
  const rawStart = browser._start.bind(browser);
  const budget = new AsyncLocalStorage();
  const withinBudget = (remainingMs = CALL_TIMEOUT_MS, fn, phase = 'tool_run') =>
    budget.run({until: now() + remainingMs - SDK_OVERHEAD_MS, phase, runs: 0}, fn);
  const snippetSeconds = cap => {
    const until = budget.getStore()?.until;
    return until === undefined ? cap : Math.min(cap, Math.floor((until - now()) / 1000));
  };
  let generation = null;
  let primePromise;
  const diagnostic = (error, phase, timeout) => {
    if (error.sdk_phase === undefined) {
      error.sdk_phase = phase;
      if (timeout >= 5) error.sdk_timeout_ms = timeout * 1000;
    }
    return error;
  };
  const current = () => !browser._closed && browser._process?.exitCode === null
    && browser._process.signalCode === null && browser._workerGeneration === generation;
  const assertCurrent = (result, seconds) => {
    if (!current()) {
      // 2.9.0 strips restartWorker and does not return BW_TIMEOUT as a code.
      // Only recognize these fixed SDK envelopes after the generation is lost.
      // Never echo untrusted snippet errors, stack traces, notes or URLs here.
      if (result?.ok === false && result.error === `Playwright code timed out after ${seconds * 1000}ms`)
        throw new BrowserServiceError('sdk_snippet_timeout');
      if (result?.ok === false && result.error === `Execution timed out after ${seconds}s; the worker was restarted.`)
        throw new BrowserServiceError('sdk_response_timeout');
      throw new BrowserServiceError('sdk_generation_lost');
    }
  };
  // Pinned 2.9.0 seam: even if a process exits between the run check and _start,
  // a replacement generation cannot receive the requested action.
  browser._start = async (...args) => {
    if (generation !== null) assertCurrent();
    const result = await rawStart(...args);
    if (generation !== null) assertCurrent();
    return result;
  };
  const prime = () => {
    if (!primePromise) {
      const timeout = snippetSeconds(15);
      primePromise = (async () => {
        if (timeout < 5) throw new BrowserServiceError('service_action_timeout');
        const result = await rawRun('return {ready:true};', {session, timeout, automaticUI: false});
        generation = browser._workerGeneration;
        assertCurrent(result, timeout);
        if (!result?.ok || !Number.isSafeInteger(generation) || generation < 1) throw new BrowserServiceError('backend_unavailable');
      })().catch(error => {
        // No model action could have been dispatched before a successful prime.
        primePromise = undefined;
        throw diagnostic(error instanceof BrowserServiceError ? error : new BrowserServiceError('backend_unavailable'), 'prime', timeout);
      });
    }
    return primePromise.then(() => assertCurrent());
  };
  const run = async (code, options = {}, phase = 'tool_run') => {
    const scope = budget.getStore();
    if (scope) {
      phase = scope.phase === 'tool_run' && scope.runs > 0 ? 'followup_run' : scope.phase;
      scope.runs++;
    }
    let timeout;
    try {
      await prime();
      timeout = snippetSeconds(options.timeout ?? SDK_SNIPPET_SECONDS);
      // The SDK silently clamps lower timeouts up to five seconds. Native Pi
      // merges a skipped auto-screenshot as a warning on the original result.
      if (timeout < 5) return {ok: false, error: 'Managed call budget exhausted before this SDK snippet started.'};
      const result = await rawRun(code, {...options, timeout});
      assertCurrent(result, timeout);
      return result;
    } catch (error) {
      if (error instanceof BrowserServiceError) throw diagnostic(error, phase, timeout);
      throw diagnostic(new BrowserServiceError(current() ? 'result_unknown' : 'sdk_generation_lost'), phase, timeout);
    }
  };
  return {withinBudget, prime, run, facade: {vault: false, run}};
}

// Pi checklist/budget/proof-copy state belongs to a lease, not to the project.
// Upstream shutdown with closeBrowserOnShutdown=false removes temporary proof
// copies only; original browser artifacts and the shared page/session survive.
export function leaseAdapter(createPiExtension, browser, session) {
  const create = () => nativeTools(createPiExtension, {browser, session, autoScreenshot: true, closeBrowserOnShutdown: false});
  let adapter = create();
  return {
    async call(tool, args, id) {
      const definition = adapter.tools.get(tool);
      if (!definition) throw new BrowserServiceError('unsupported_operation');
      try {
        const result = await definition.execute(id, args, undefined, undefined, {});
        // Native 2.9.0 reports unsupported APIs in details.ok, while Pi reads
        // isError for the tool event. Preserve the original evidence and text.
        return result?.details?.ok === false ? {...result, isError: true} : result;
      } catch (error) {
        // These pinned native preconditions reject before dispatching code.
        const message = error.message;
        if (message === 'Initialize browser_evidence with every atomic task requirement before browsing.'
            || /^Browser step budget \(\d+\) is exhausted\. Provide the best final answer from collected evidence\.$/.test(message)) {
          return {isError: true, content: [{type: 'text', text: message}], details: {ok: false, error: message}};
        }
        throw error;
      }
    },
    async release() {
      await adapter.handlers.get('session_shutdown')?.();
      adapter = create();
    },
    async close() { await adapter.handlers.get('session_shutdown')?.(); },
  };
}

// beginAction() already removed the previous session file, so a missing
// checkpoint is safe: the result stands and the failure is only a diagnostic.
export async function saveCheckpoint(target, page, log, details) {
  try { await target.checkpoint(page); }
  catch {
    try { log({event: 'browser_service_checkpoint_failed', ...details}); } catch { /* Diagnostics never change results. */ }
  }
}

// Tabs persist across Runs, so blank tabs and popups would accumulate. When a
// Run releases the browser, close blank and popup tabs other than the selected
// one, then the oldest beyond the cap; at least one tab always stays open.
export const MAX_TABS = 8;
export async function reclaimTabs(pages, active, maxTabs = MAX_TABS) {
  const open = pages.filter(page => !page.isClosed());
  const keep = open.includes(active) ? active : open.at(-1);
  const extra = [];
  for (const page of open) {
    if (page === keep) continue;
    const popup = await page.opener().then(opener => !!opener, () => false);
    if (page.url() === 'about:blank' || popup) extra.push(page);
  }
  const rest = open.filter(page => !extra.includes(page));
  extra.push(...rest.filter(page => page !== keep).slice(0, Math.max(0, rest.length - maxTabs)));
  for (const page of extra) await page.close({runBeforeUnload: false}).catch(() => {});
  return extra.length;
}

// No personal browser profile, no exported cookie hydration and no per-Run CDP.
// One BetterWright instance owns its native worker, persistent Context and session.
export async function createBetterWrightBackend({project_id, session_id, account = 'A', isolated_id, state}, env = process.env,
    {log = event => console.error(JSON.stringify(event))} = {}) {
  const identity = runtimeIdentity({...env, AGENT_DISPATCHER_RUN_ID: `${project_id}/browser/execute/service`});
  if (account === 'B') {
    identity.home = path.join(identity.home, 'account-b');
    identity.profile = 'project-b';
  }
  if (isolated_id) {
    identity.home = path.join(identity.home, 'experiments', isolated_id);
    identity.profile = 'isolated';
  }
  const target = trustedTarget(identity, state);
  const releaseLock = await acquireProfileLock(identity.home, identity.profile);
  let browser;
  try {
    const [{BetterWright}, {createPiExtension}] = await Promise.all([
      import('betterwright'), import('betterwright/pi-extension'),
    ]);
    browser = new BetterWright({home: identity.home, profile: identity.profile, headless: identity.headless,
      hostTarget: target,
      upstreamProxy: identity.upstreamProxy,
      adBlock: false, vault: false, credentialCapture: false, downloadPolicy: 'deny',
      parkBackgroundPages: false});
    const guarded = guardedSDK(browser, session_id);
    const adapter = leaseAdapter(createPiExtension, guarded.facade, session_id);
    let closed = false;
    let aligned = false;
    async function prime() {
      await guarded.prime();
      if (aligned) return;
      const index = target.restoredPageIndex();
      if (index >= 0) {
        const result = await guarded.run(`await usePage(${index}); return {restored:true};`,
          {session: session_id, timeout: 5, automaticUI: false}, 'observe');
        if (!result?.ok) throw new BrowserServiceError('backend_unavailable');
      }
      aligned = true;
    }
    async function checkpoint() {
      if (!target.persistentSessions) return;
      await saveCheckpoint(target, await activePage(), log, {project_id, account, isolated: !!isolated_id});
    }
    async function runHuman(code) {
      if (closed) throw new BrowserServiceError('backend_unavailable');
      await prime();
      // Human text never enters a model prompt/result or a trace directory.
      const result = await guarded.run(code, {session: session_id, timeout: 15, automaticUI: false}, 'human');
      if (!result?.ok) throw new BrowserServiceError('result_unknown');
      return result;
    }
    const activePage = async () => {
      await prime();
      return target.activePage(code => guarded.run(code, {session: session_id, timeout: 5, automaticUI: false}, 'human'));
    };
    const requireSite = (page, site) => {
      if (page.isClosed() || new URL(page.url()).origin !== site) throw new BrowserServiceError('identity_unverified');
    };
    const exportState = async (site, page) => {
      requireSite(page, site);
      const context = target.context();
      const snapshot = await deadline(context.storageState({indexedDB: true}), 15000, 'service_action_timeout');
      const host = new URL(site).hostname;
      snapshot.cookies = snapshot.cookies.filter(cookie => {
        const domain = cookie.domain.replace(/^\./, '');
        return host === domain || (cookie.domain.startsWith('.') && host.endsWith('.' + domain));
      });
      snapshot.origins = snapshot.origins.filter(origin => origin.origin === site);
      snapshot.sessions = {};
      snapshot.sessions[site] = await deadline(page.evaluate(() => Object.fromEntries(Object.entries(sessionStorage))), 15000, 'service_action_timeout');
      requireSite(page, site);
      snapshot.source = {session_id, page_url: page.url()};
      return snapshot;
    };
    const baseline = async (spec, page) => {
      const {kind = 'json_pointer', url, pointer, expected, query, variables, role_pointer, expected_role, bearer} = spec;
      requireSite(page, new URL(url).origin);
      const outcome = await deadline(page.evaluate(async ({kind, url, pointer, expected, query, variables, role_pointer, expected_role, bearer}) => {
        const eq = (val, exp) => typeof val === 'string' ? val === exp
          : (typeof val === 'number' && Number.isFinite(val)) || typeof val === 'boolean' ? String(val) === exp : false;
        const atPointer = (obj, ptr) => {
          let cur = obj;
          for (const name of ptr.split('/').slice(1)) cur = cur?.[name.replaceAll('~1', '/').replaceAll('~0', '~')];
          return cur;
        };
        const headers = {};
        if (bearer) {
          const store = bearer.storage === 'session' ? sessionStorage : localStorage;
          const value = store.getItem(bearer.key);
          if (value) headers.Authorization = 'Bearer ' + value;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 10000);
        try {
          const init = kind === 'graphql_post'
            ? {
                method: 'POST', credentials: 'include', redirect: 'error', signal: controller.signal,
                headers: {...headers, 'Content-Type': 'application/json'},
                body: JSON.stringify(variables ? {query, variables} : {query}),
              }
            : {credentials: 'include', redirect: 'error', headers, signal: controller.signal};
          const response = await fetch(url, init);
          if (!response.ok) return 'unverified';
          if (kind === 'html_text') {
            const text = await response.text();
            if (!text.includes(expected)) return 'unverified';
            if (expected_role && !text.includes(expected_role)) return 'degraded';
            return 'ok';
          }
          const body = await response.json();
          if (!eq(atPointer(body, pointer), expected)) return 'unverified';
          if (expected_role && !eq(atPointer(body, role_pointer), expected_role)) return 'degraded';
          return 'ok';
        } catch { return 'unverified'; }
        finally { clearTimeout(timer); }
      }, {kind, url, pointer, expected, query, variables, role_pointer, expected_role, bearer}), 15000, 'service_action_timeout');
      if (outcome === 'degraded') throw new BrowserServiceError('identity_degraded');
      return outcome === 'ok';
    };
    return {
      async exportState(site) {
        const page = await activePage();
        const snapshot = await exportState(site, page);
        if (await activePage() !== page) throw new BrowserServiceError('identity_unverified');
        return snapshot;
      },
      async captureIdentity(site, args) {
        const page = await activePage();
        if (!await baseline(args, page)) throw new BrowserServiceError('identity_unverified');
        const snapshot = await exportState(site, page);
        if (await activePage() !== page) throw new BrowserServiceError('identity_unverified');
        await target.checkpoint(page);
        return snapshot;
      },
      async baseline(args) {
        const page = await activePage();
        const verified = await baseline(args, page);
        return verified && await activePage() === page;
      },
      async navigate(url) {
        await runHuman('await page.goto(' + JSON.stringify(url) + ", {waitUntil:'domcontentloaded',timeout:15000}); return {ready:true};");
      },
      async call(tool, args, id, remainingMs) {
        if (closed) throw new BrowserServiceError('backend_unavailable');
        return guarded.withinBudget(remainingMs, async () => {
          await prime();
          await target.beginAction();
          if (tool === 'browser' && args.private_fill) {
            await runHuman(privateFillCode(args.private_fill));
            await checkpoint();
            return {content:[{type:'text',text:JSON.stringify({filled:true,field:args.private_fill.field,site:args.private_fill.site})}],details:{ok:true}};
          }
          const result = await adapter.call(tool, args, id);
          await checkpoint();
          return result;
        });
      },
      async observe(remainingMs) {
        if (closed) throw new BrowserServiceError('backend_unavailable');
        return guarded.withinBudget(remainingMs, async () => {
          await prime();
          const result = await guarded.run('return {url: page.url(), title: await page.title()};',
            {session: session_id, timeout: 15, automaticUI: false});
          if (!result?.ok) throw new BrowserServiceError('backend_unavailable');
          return result.result;
        }, 'observe');
      },
      async release() {
        await adapter.release();
        let context;
        try { context = target.context(); } catch { return; } // Never started: nothing to reclaim.
        try {
          if (await reclaimTabs(context.pages(), target.selected())) {
            await saveCheckpoint(target, target.selected() ?? undefined, log, {project_id, account, isolated: !!isolated_id});
          }
        } catch {
          try { log({event: 'browser_service_tab_reclaim_failed', project_id, account}); } catch { /* diagnostics only */ }
        }
      },
      async takeover(entryUrl) {
        // Headless Chromium otherwise inherits its tiny 780x493 window. Keep
        // human screenshots and mouse coordinates in the same desktop viewport.
        if (entryUrl !== undefined) {
          const url = new URL(entryUrl);
          if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new BrowserServiceError('invalid_request');
          await runHuman("if (page.url() === 'about:blank') await page.goto(" + JSON.stringify(url.href) + ", {waitUntil:'domcontentloaded',timeout:10000}); return {ready:true};");
        }
        await runHuman(`${HUMAN_VIEWPORT} return {ready:true};`);
      },
      async handback() {
        // Save the actual browser state at the human handoff, independently of
        // whether the application has finished establishing authentication.
        await checkpoint();
      },
      async human(args) {
        if (args.action === 'screenshot') return captureHumanFrame(await activePage());
        await target.beginAction();
        await runHuman(humanCode(args));
        await checkpoint();
        return {performed: true};
      },
      async close() {
        if (closed) return;
        try {
          // Native hook cleans only its temporary proof artifacts; the browser service
          // alone closes the backend. Never call this when a Run releases.
          await adapter.close();
          await browser.close();
          await target.close(); // Also owns contexts whose CDP attachment failed.
          if (isolated_id) await fs.rm(identity.home, {recursive: true, force: true});
          await releaseLock();
          closed = true;
        } catch { throw new BrowserServiceError('backend_unavailable'); }
      },
    };
  } catch (error) {
    if (browser) await browser.close().catch(() => {});
    await releaseLock();
    throw new BrowserServiceError('backend_unavailable');
  }
}
