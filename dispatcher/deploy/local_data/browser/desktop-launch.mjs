// Launch a standard desktop Chromium process and attach through private CDP.
// Raw handles and the endpoint stay inside the browser service; network egress still uses
// BetterWright's policy guard, including when the display is virtual.
import {spawn} from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {deadline, BrowserServiceError} from './browser-service-protocol.mjs';

const CDP_CLOSE_TIMEOUT_MS = 1000;

async function stop(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const ended = new Promise(resolve => child.once('exit', resolve));
  child.kill('SIGTERM');
  const timer = setTimeout(() => child.kill('SIGKILL'), 2500);
  try { await ended; } finally { clearTimeout(timer); }
}

function endpointAt(port) {
  return new Promise((resolve, reject) => {
    // Never let injected proxy environment variables route this private
    // control request through the recording gateway.
    const request = http.get({hostname:'127.0.0.1', port, path:'/json/version', agent:false}, response => {
      let body = '';
      response.on('data', chunk => { body += chunk; if (body.length > 16_384) request.destroy(); });
      response.once('end', () => {
        try {
          const url = new URL(JSON.parse(body).webSocketDebuggerUrl);
          if (url.protocol !== 'ws:' || url.hostname !== '127.0.0.1' || url.port !== String(port)) throw new Error();
          resolve(url.href);
        } catch { reject(new BrowserServiceError('backend_unavailable')); }
      });
    });
    request.setTimeout(300, () => request.destroy());
    request.once('error', reject);
  });
}

export async function launchDesktop(identity, profile, proxyUrl, chromium) {
  let display, child, browser, context, closing, failed = false;
  const close = () => closing ??= (async () => {
    try {
      if (browser?.isConnected()) {
        await deadline(
          browser.newBrowserCDPSession().then(session => session.send('Browser.close')),
          CDP_CLOSE_TIMEOUT_MS,
        ).catch(() => {}); // A disconnect or stalled CDP still needs process cleanup.
      }
      await stop(child);
      if (browser) await deadline(browser.close(), CDP_CLOSE_TIMEOUT_MS).catch(() => {});
    } finally { await stop(display); }
  })();
  try {
    let displayName = process.env.DISPLAY;
    if (!displayName) {
      display = spawn('Xvfb', ['-displayfd','3','-screen','0','1440x900x24','-nolisten','tcp'], {stdio:['ignore','ignore','ignore','pipe']});
      displayName = await new Promise((resolve, reject) => {
        let text = '';
        const timer = setTimeout(() => reject(new BrowserServiceError('backend_unavailable')), 5000);
        display.once('error', () => { clearTimeout(timer); reject(new BrowserServiceError('backend_unavailable')); });
        display.once('exit', () => { clearTimeout(timer); reject(new BrowserServiceError('backend_unavailable')); });
        display.stdio[3].on('data', chunk => {
          text += chunk;
          if (/^\d+\n/.test(text)) { clearTimeout(timer); resolve(':' + text.trim()); }
        });
      });
      display.once('exit', () => { if (!closing) child?.kill('SIGTERM'); });
    }
    const preferencesFile = path.join(profile, 'Default', 'Preferences');
    await fs.mkdir(path.dirname(preferencesFile), {recursive:true, mode:0o700});
    let preferences = {};
    try { preferences = JSON.parse(await fs.readFile(preferencesFile, 'utf8')); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (identity.locale) preferences.intl = {...preferences.intl, accept_languages:identity.locale};
    preferences.credentials_enable_service = false;
    preferences.profile = {...preferences.profile, password_manager_enabled:false};
    preferences.session = {...preferences.session, restore_on_startup:5};
    const temporary = preferencesFile + '.' + randomUUID() + '.tmp';
    try {
      await fs.writeFile(temporary, JSON.stringify(preferences), {mode:0o600, flag:'wx'});
      await fs.rename(temporary, preferencesFile);
    } finally { await fs.rm(temporary, {force:true}); }
    const reservation = net.createServer();
    await new Promise((resolve, reject) => { reservation.once('error',reject); reservation.listen(0,'127.0.0.1',resolve); });
    const port = reservation.address().port;
    await new Promise(resolve => reservation.close(resolve));
    child = spawn(identity.executablePath, [
      ...identity.chromiumArgs, '--no-first-run','--no-default-browser-check',
      '--remote-debugging-port=' + port,'--remote-debugging-address=127.0.0.1',
      '--user-data-dir=' + profile,'--window-size=1440,900',
      ...(identity.locale ? ['--lang=' + identity.locale] : []),
      '--proxy-server=' + proxyUrl,'--proxy-bypass-list=<-loopback>',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp','about:blank',
    ], {env:{...process.env, DISPLAY:displayName, ...(identity.timezoneId ? {TZ:identity.timezoneId} : {})}, stdio:'ignore'});
    child.once('error', () => { failed = true; });
    child.once('exit', () => { if (!closing) void close(); });
    let cdpUrl;
    for (let attempt = 0; attempt < 60; attempt++) {
      if (failed || child.exitCode !== null || child.signalCode !== null) throw new BrowserServiceError('backend_unavailable');
      try { cdpUrl = await endpointAt(port); break; } catch {}
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    if (!cdpUrl) throw new BrowserServiceError('backend_unavailable');
    browser = await chromium.connectOverCDP(cdpUrl, {noDefaults:true, timeout:10_000});
    context = browser.contexts()[0];
    if (!context || browser.contexts().length !== 1) throw new BrowserServiceError('backend_unavailable');
    const prepared = new WeakMap();
    const preparePage = page => {
      if (!prepared.has(page)) prepared.set(page, page.setViewportSize({width:1440,height:900}));
      return prepared.get(page);
    };
    context.on('page', page => { void preparePage(page).catch(() => {}); });
    await Promise.all(context.pages().map(preparePage));
    return {context, cdpUrl, close, preparePage};
  } catch { await close(); throw new BrowserServiceError('backend_unavailable'); }
}
