// Trusted host adapter. Raw Playwright handles and secrets stay inside the browser service.
// BetterWright still drives AI snippets through its guard and restricted realm.
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {deadline, BrowserServiceError} from './browser-service-protocol.mjs';
import {launchDesktop} from './desktop-launch.mjs';
const require = createRequire(import.meta.url);
export function playwright() {
  try { return require('playwright'); }
  catch { return require('/usr/local/lib/node_modules/playwright'); }
}
// The nonce is private host control, not a model-visible page selector. The
// Playwright binding supplies the actual Page handle from the SDK's current tab.
export async function activePageBinding(context) {
  const name = '__service_page_' + randomUUID().replaceAll('-', '');
  const pending = new Map();
  await context.exposeBinding(name, ({page, frame}, nonce) => {
    const request = pending.get(nonce);
    if (!request || frame !== page.mainFrame() || (request.page && request.page !== page)) throw new BrowserServiceError('identity_unverified');
    request.page = page;
    return true;
  });
  return async run => {
    const nonce = randomUUID();
    const request = {};
    pending.set(nonce, request);
    try {
      const result = await run('return await page.evaluate(({name, nonce}) => window[name](nonce), ' + JSON.stringify({name, nonce}) + ');');
      if (!result?.ok || result.result !== true || !request.page || request.page.isClosed()) throw new BrowserServiceError('identity_unverified');
      return request.page;
    } finally { pending.delete(nonce); }
  };
}

// Cookies are context-wide; sessionStorage belongs to a top-level tab and an
// origin (including child frames). Never flatten distinct tabs into one jar.
const cookieKey = cookie => JSON.stringify([cookie.name, cookie.domain, cookie.path, cookie.partitionKey ?? null]);
export async function saveSessionState(context, file, activePage = null) {
  const {cookies} = await deadline(context.storageState(), 5000, 'service_action_timeout');
  const pages = context.pages();
  const tabs = await Promise.all(pages.map(async page => {
    const origins = new Map(), conflicts = new Set();
    await Promise.all(page.frames().map(async frame => {
      try {
        const site = new URL(frame.url()).origin;
        if (!/^https?:/.test(site)) return;
        const snapshot = await deadline(frame.evaluate(() => ({
          site: location.origin, values: Object.fromEntries(Object.entries(sessionStorage)),
        })), 2000, 'service_action_timeout');
        if (snapshot.site !== site) return;
        const values = Object.fromEntries(Object.entries(snapshot.values).sort(([a], [b]) => a.localeCompare(b)));
        if (origins.has(site) && JSON.stringify(origins.get(site)) !== JSON.stringify(values)) conflicts.add(site);
        else origins.set(site, values);
      } catch { /* Detached or opaque frames have no stable readable state. */ }
    }));
    return {url: page.url(), frames: [...origins].filter(([site]) => !conflicts.has(site)).map(([site, values]) => ({site, values}))};
  }));
  const temp = file + '.' + randomUUID() + '.tmp';
  try {
    await fs.writeFile(temp, JSON.stringify({version: 2, cookies, tabs, activeTab: pages.indexOf(activePage)}), {mode: 0o600, flag: 'wx'});
    await fs.rename(temp, file);
  } finally { await fs.rm(temp, {force: true}); }
}

// Playwright propagates a page preload to cross-process iframes as well. Each
// origin's disposable script is removed after its first trusted frame invokes
// the private binding; logout cannot reinstall the old token on navigation.
// Tabs start blank: restoring state never follows a saved URL or repeats SSO.
export async function restoreTabSessions(context, tabs) {
  const pages = context.pages();
  for (let index = 0; index < tabs.length; index++) {
    const page = pages[index] ?? await context.newPage();
    const binding = '__service_restore_' + randomUUID().replaceAll('-', '');
    const pending = new Map();
    let topSite = null;
    try { const site = new URL(tabs[index].url).origin; if (/^https?:/.test(site)) topSite = site; } catch { /* Legacy checkpoint has no tab URL. */ }
    await page.exposeBinding(binding, async ({page: caller}, nonce) => {
      const item = pending.get(nonce);
      if (caller !== page || !item) return;
      // The nonce only removes a preload; no state is returned. A redirect
      // between hydration and this callback must not leave that preload live.
      pending.delete(nonce);
      await item.script.dispose();
    });
    for (const {site, values, localStorage: local = []} of tabs[index].frames) {
      if (typeof site !== 'string' || !/^https?:/.test(site) || !values || typeof values !== 'object') throw new BrowserServiceError('backend_unavailable');
      const nonce = randomUUID();
      const script = await page.addInitScript(({site, topSite, values, local, binding, nonce}) => {
        const ancestors = location.ancestorOrigins;
        const rootSite = ancestors?.length ? ancestors[ancestors.length - 1] : location.origin;
        if (location.origin !== site || (topSite && rootSite !== topSite)) return;
        for (const {name, value} of local) {
          if (localStorage.getItem(name) === null) localStorage.setItem(name, value);
        }
        for (const [name, value] of Object.entries(values)) {
          if (sessionStorage.getItem(name) === null) sessionStorage.setItem(name, value);
        }
        void globalThis[binding](nonce);
      }, {site, topSite, values, local, binding, nonce});
      if (typeof script?.dispose !== 'function') throw new BrowserServiceError('backend_unavailable');
      pending.set(nonce, {site, script});
    }
  }
}

export async function restoreSessionState(context, file) {
  let saved;
  try { saved = JSON.parse(await fs.readFile(file, 'utf8')); }
  catch (error) { if (error.code === 'ENOENT') return; throw new BrowserServiceError('backend_unavailable'); }
  finally { await fs.rm(file, {force: true}); }
  // Accept the first patch's single-tab checkpoints during an upgrade.
  const tabs = saved.tabs ?? (saved.sessions && [{frames: Object.entries(saved.sessions).map(([site, values]) => ({site, values}))}]);
  if (!Array.isArray(saved.cookies) || !Array.isArray(tabs)) throw new BrowserServiceError('backend_unavailable');
  const present = new Set((await context.cookies()).map(cookieKey));
  const now = Date.now() / 1000;
  await context.addCookies(saved.cookies.filter(cookie =>
    (cookie.expires === -1 || cookie.expires > now) && !present.has(cookieKey(cookie))));
  await restoreTabSessions(context, tabs);
  return Number.isInteger(saved.activeTab) && saved.activeTab >= 0 ? context.pages()[saved.activeTab] ?? null : null;
}

export function trustedTarget(identity, state) {
  let context;
  let shutdown;
  let bindPage;
  let checkpointWork = Promise.resolve();
  let selectedPage = null;
  let restoredPage = null;
  let desktop = null;
  const profile = path.join(identity.home, 'browser', 'profiles', identity.profile);
  const sessionFile = state ? null : path.join(identity.home, identity.profile + '-session.json');
  const checkpoint = (page = selectedPage) => {
    if (page) selectedPage = page;
    const current = context;
    checkpointWork = checkpointWork.catch(() => {}).then(async () => {
      if (current && context === current && sessionFile) await saveSessionState(current, sessionFile, selectedPage);
    });
    return checkpointWork;
  };
  const beginAction = async () => {
    await checkpointWork.catch(() => {});
    if (sessionFile) await fs.rm(sessionFile, {force: true});
  };
  const close = async () => {
    if (!context && !desktop) return;
    if (!shutdown) {
      const current = context;
      shutdown = (async () => {
        try {
          // Capture before the SDK teardown closes Chromium. Keep the state
          // private to the browser service.
          if (sessionFile && current) await checkpoint();
        } catch {
          // Invalidation is best-effort when the underlying store has failed.
          await fs.rm(sessionFile, {force: true}).catch(() => {});
          throw new BrowserServiceError('backend_unavailable');
        } finally {
          if (desktop) {
            await desktop.close();
            desktop = null;
          } else {
            await current.close();
          }
          if (context === current) context = null;
        }
      })();
      shutdown.catch(() => { shutdown = null; });
    }
    await shutdown;
  };
  return {
    close, checkpoint, beginAction, persistentSessions: !!sessionFile,
    restoredPageIndex: () => restoredPage ? context.pages().indexOf(restoredPage) : -1,
    async activePage(run) {
      if (!context || !bindPage) throw new BrowserServiceError('backend_unavailable');
      selectedPage = await bindPage(run);
      if (desktop) await desktop.preparePage(selectedPage);
      return selectedPage;
    },
    async connect({proxyUrl}) {
      await close();
      shutdown = null;
      bindPage = null;
      const {chromium} = playwright();
      await fs.mkdir(profile, {recursive: true, mode: 0o700});
      // Remove stale endpoint metadata before Chromium selects a fresh port.
      await fs.rm(path.join(profile, 'DevToolsActivePort'), {force: true});
      let cdpUrl;
      if (identity.launchMode === 'desktop') {
        desktop = await launchDesktop(identity, profile, proxyUrl, chromium);
        context = desktop.context;
        cdpUrl = desktop.cdpUrl;
      } else context = await chromium.launchPersistentContext(profile, {
        executablePath: identity.executablePath, headless: identity.headless ?? true,
        args: [...identity.chromiumArgs, '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1', '--proxy-bypass-list=<-loopback>'],
        proxy: {server: proxyUrl}, acceptDownloads: false,
        locale: identity.locale, timezoneId: identity.timezoneId,
      });
      const openedContext = context;
      context.once('close', () => {
        if (context === openedContext) { context = null; selectedPage = null; }
      });
      restoredPage = sessionFile ? await restoreSessionState(context, sessionFile) : null;
      selectedPage = restoredPage;
      bindPage = await activePageBinding(context);
      if (state) {
        await context.clearCookies();
        await context.addCookies(state.cookies);
        const sites = new Set([...(state.origins ?? []).map(origin => origin.origin), ...Object.keys(state.sessions ?? {})]);
        await restoreTabSessions(context, [{url: state.source?.page_url, frames: [...sites].map(site => ({
          site, values: state.sessions?.[site] ?? {},
          localStorage: state.origins?.find(origin => origin.origin === site)?.localStorage ?? [],
        }))}]);
        restoredPage = context.pages()[0];
        selectedPage = restoredPage;
      }
      if (!cdpUrl) {
        const [port, endpoint] = (await fs.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).trim().split('\n');
        cdpUrl = `ws://127.0.0.1:${port}${endpoint}`;
      }
      let closed = false;
      return {provider: {cdpUrl}, get closed() { return closed; },
        async close() {
          closed = true;
          await close();
        }};
    },
    context() { if (!context) throw new Error('Browser not started'); return context; },
    selected() { return selectedPage; },
  };
}
