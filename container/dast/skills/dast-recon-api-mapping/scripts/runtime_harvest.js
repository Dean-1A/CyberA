#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * CyberA DAST Recon — Headless SPA Runtime Harvester (depth mode).
 *
 * Drives Puppeteer (`puppeteer-core`) across configured and discovered SPA
 * routes to record API requests, request bodies, optional forwarded responses,
 * WebSocket frames (via CDP), and SSE endpoints while bypassing client-side
 * render, interceptor, and content gates.
 *
 * Usage:
 *   node runtime_harvest.js <config.json>
 */
'use strict';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const fs = require('fs');
const path = require('path');

const CHROMIUM_CANDIDATES = [
  '/opt/cyberagent-browser/chromium',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
];

function defaultChromium() {
  if (process.env.CHROMIUM) return process.env.CHROMIUM;
  for (const binPath of CHROMIUM_CANDIDATES) {
    if (fs.existsSync(binPath)) return binPath;
  }
  return '/usr/bin/chromium';
}

function loadCfg(configPath) {
  const c = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  if (!c.baseUrl) {
    throw new Error('config.baseUrl required');
  }
  c.chromium = c.chromium || process.env.CHROMIUM || defaultChromium();
  c.neutralize = c.neutralize || {
    fields: ['response_code', 'code', 'errno', 'ret', 'status'],
    success: 0,
    flags: { success: true },
  };
  c.forward = c.forward === true;
  c.apiPattern = new RegExp(c.apiPattern || '/api/|/rest/|/service/|/graphql|/gateway/');
  c.loginUrlPattern = c.loginUrlPattern || '/login';
  c.routes = Array.isArray(c.routes) && c.routes.length > 0 ? c.routes : ['/'];
  c.waitMs = c.waitMs || 1200;
  c.perRouteMs = c.perRouteMs || 900;
  c.headless = c.headless !== false;
  c.waitUntil = c.waitUntil || 'domcontentloaded';
  c.routeTimeout = c.routeTimeout || 12000;
  c.captureResponses = c.captureResponses !== false;
  c.recordWs = c.recordWs !== false;
  c.respMax = c.respMax || 600;
  c.proxy =
    c.proxy ||
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    '';
  for (const stub of c.stubs || []) {
    stub._re = new RegExp(stub.match);
  }
  return c;
}

function cookieValue(rawValue) {
  if (typeof rawValue === 'string' && rawValue.startsWith('b64json:')) {
    return Buffer.from(rawValue.slice('b64json:'.length), 'utf8').toString('base64');
  }
  if (typeof rawValue === 'string' && rawValue.startsWith('json:')) {
    return rawValue.slice('json:'.length);
  }
  return rawValue;
}

function neutralizeJson(rawText, neutralizeCfg, force = false) {
  try {
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { text: rawText, mutated: false };
    }
    const fields =
      neutralizeCfg && Array.isArray(neutralizeCfg.fields) ? neutralizeCfg.fields : [];
    let mutated = false;
    for (const field of fields) {
      if (force || (field in parsed && parsed[field] !== neutralizeCfg.success)) {
        parsed[field] = neutralizeCfg.success;
        mutated = true;
      }
    }
    if (!mutated && !force) {
      return { text: rawText, mutated: false };
    }
    Object.assign(parsed, (neutralizeCfg && neutralizeCfg.flags) || {});
    return { text: JSON.stringify(parsed), mutated: true };
  } catch (_) {
    return { text: rawText, mutated: false };
  }
}

function buildOfflineResponse(neutralizeCfg) {
  const baseline = JSON.stringify({ data: {}, list: [], total: 0 });
  return neutralizeJson(baseline, neutralizeCfg, true).text;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function attachWebSocketCapture(page, origin, respMax, wsLog) {
  try {
    const cdp = await page.target().createCDPSession();
    await cdp.send('Network.enable');
    const socketUrls = Object.create(null);
    cdp.on('Network.webSocketCreated', (evt) => {
      socketUrls[evt.requestId] = evt.url;
    });
    const pushFrame = (direction) => (evt) => {
      const payload = evt.response && evt.response.payloadData;
      if (payload != null) {
        wsLog.push({
          url: (socketUrls[evt.requestId] || '').replace(origin, ''),
          dir: direction,
          data: String(payload).slice(0, respMax),
        });
      }
    };
    cdp.on('Network.webSocketFrameSent', pushFrame('send'));
    cdp.on('Network.webSocketFrameReceived', pushFrame('recv'));
  } catch (err) {
    console.log('[ws] CDP capture unavailable:', err.message);
  }
}

async function main() {
  let puppeteer;
  try {
    puppeteer = require('puppeteer-core');
  } catch (_) {
    console.error('[!] Install dependencies in scripts/ first (`npm install` for puppeteer-core).');
    process.exit(1);
  }

  const configPath = process.argv[2] || 'config.json';
  const cfg = loadCfg(configPath);
  const parsedBase = new URL(cfg.baseUrl);
  const origin = parsedBase.origin;
  const host = parsedBase.hostname;

  const records = [];
  const seenChunks = new Set();
  const wsFrames = [];
  const sseEndpoints = new Set();

  const launchArgs = [
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--ignore-certificate-errors',
  ];
  if (cfg.proxy) {
    launchArgs.push(`--proxy-server=${cfg.proxy}`);
  }

  const browser = await puppeteer.launch({
    executablePath: cfg.chromium,
    headless: cfg.headless ? 'new' : false,
    args: launchArgs,
  });

  try {
    const page = await browser.newPage();

    if (cfg.recordWs) {
      await attachWebSocketCapture(page, origin, cfg.respMax, wsFrames);
    }

    if (cfg.localStorage) {
      await page.evaluateOnNewDocument((kv) => {
        try {
          for (const key of Object.keys(kv)) {
            localStorage.setItem(key, kv[key]);
          }
        } catch (_) {}
      }, cfg.localStorage);
    }

    await page.evaluateOnNewDocument((loginPattern) => {
      const isLogin = (dest) => {
        try {
          return String(dest).indexOf(loginPattern) >= 0;
        } catch (_) {
          return false;
        }
      };
      try {
        const origPush = history.pushState;
        const origReplace = history.replaceState;
        history.pushState = function (s, t, u) {
          if (isLogin(u)) return;
          return origPush.apply(this, arguments);
        };
        history.replaceState = function (s, t, u) {
          if (isLogin(u)) return;
          return origReplace.apply(this, arguments);
        };
      } catch (_) {}
    }, cfg.loginUrlPattern);

    if (cfg.forward) {
      page.on('response', async (resp) => {
        const respUrl = resp.url();
        if (!cfg.apiPattern.test(respUrl)) return;
        const reqMethod = resp.request().method();
        const entry = records.find(
          (r) => r.full === respUrl && r.m === reqMethod && r.status == null
        );
        if (!entry) return;
        entry.status = resp.status();
        entry.ct = resp.headers()['content-type'] || '';
        if (cfg.captureResponses) {
          try {
            entry.resp = (await resp.text()).slice(0, cfg.respMax);
          } catch (_) {}
        }
      });
    }

    await page.setRequestInterception(true);
    page.on('request', async (req) => {
      const url = req.url();
      const method = req.method();

      if (/\.js(\?|$)/.test(url) && /\/assets\/|\/static\/|\/js\//.test(url)) {
        seenChunks.add(url.split('/').pop());
      }

      if (
        req.isNavigationRequest() &&
        req.frame() === page.mainFrame() &&
        url.includes(cfg.loginUrlPattern) &&
        records.length > 3
      ) {
        return req.respond({ status: 204, body: '' });
      }

      if (!cfg.apiPattern.test(url)) {
        return req.continue();
      }

      const postData = req.postData();
      const entry = {
        m: method,
        u: url.replace(origin, '').split('?')[0],
        full: url,
        b: postData ? postData.slice(0, 400) : null,
      };
      records.push(entry);

      // Explicit L1 stubs take priority over forwarding.
      const matchedStub = (cfg.stubs || []).find((s) => s._re.test(url));
      if (matchedStub) {
        return req.respond({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(matchedStub.body),
        });
      }

      // Short-circuit SSE streams so interception does not stall.
      const acceptHeader = req.headers().accept || '';
      if (/text\/event-stream/i.test(acceptHeader)) {
        sseEndpoints.add(entry.u);
        return req.respond({ status: 200, contentType: 'application/json', body: '{}' });
      }

      if (!cfg.forward) {
        return req.respond({
          status: 200,
          contentType: 'application/json',
          body: buildOfflineResponse(cfg.neutralize),
        });
      }

      return req.continue();
    });

    if (Array.isArray(cfg.cookies)) {
      for (const item of cfg.cookies) {
        await page.setCookie({
          name: item.name,
          value: cookieValue(item.value),
          domain: host,
          path: item.path || '/',
        });
      }
    }

    await page
      .goto(cfg.baseUrl, { waitUntil: cfg.waitUntil, timeout: 45000 })
      .catch((err) => console.log('[goto]', err.message));
    await sleep(cfg.waitMs);

    const shell = await page.evaluate(() => ({
      url: location.href,
      loginForm: Boolean(document.querySelector('input[type=password]')),
      links: Array.from(document.querySelectorAll('a[href^="/"]')).map((el) =>
        el.getAttribute('href')
      ),
    }));
    console.log(`[*] Boot state: url=${shell.url} loginForm=${shell.loginForm}`);
    if (shell.loginForm) {
      console.log('[!] Still on login shell — verify render-gate cookies/localStorage in config.');
    }

    const routes = Array.from(
      new Set([...cfg.routes, ...shell.links.filter((href) => href && href.length > 1)])
    );
    const perRoute = {};
    for (const rt of routes) {
      const startIdx = records.length;
      try {
        await page.goto(new URL(rt, cfg.baseUrl).href, {
          waitUntil: cfg.waitUntil,
          timeout: cfg.routeTimeout,
        });
      } catch (_) {}
      await sleep(cfg.perRouteMs);
      perRoute[rt] = Array.from(
        new Set(records.slice(startIdx).map((r) => `${r.m} ${r.u}`))
      );
    }

    const uniq = Array.from(new Set(records.map((r) => `${r.m} ${r.u}`))).sort();
    const wsEndpoints = Array.from(new Set(wsFrames.map((f) => f.url)))
      .filter(Boolean)
      .sort();

    const outDir = path.dirname(configPath);
    fs.writeFileSync(
      path.join(outDir, 'runtime_api.json'),
      JSON.stringify(
        {
          shell,
          uniq,
          perRoute,
          rec: records,
          ws: wsFrames,
          wsEndpoints,
          sse: Array.from(sseEndpoints),
        },
        null,
        2
      )
    );

    const mergedPaths = new Set(uniq.map((entry) => entry.split(' ')[1]));
    const staticApiFile = path.join(outDir, 'api_static.txt');
    if (fs.existsSync(staticApiFile)) {
      for (const line of fs.readFileSync(staticApiFile, 'utf8').split('\n')) {
        if (line) mergedPaths.add(line);
      }
    }
    fs.writeFileSync(
      path.join(outDir, 'api_merged.txt'),
      Array.from(mergedPaths).sort().join('\n')
    );

    console.log(`[+] Runtime endpoints (method + path): ${uniq.length}`);
    console.log(`[+] JS chunks observed: ${seenChunks.size}`);
    if (cfg.recordWs) {
      console.log(
        `[+] WebSocket endpoints: ${wsEndpoints.length} (${wsFrames.length} frames) | SSE: ${sseEndpoints.size}`
      );
    }
    if (cfg.captureResponses) {
      const withBody = records.filter((r) => r.resp != null).length;
      console.log(`[+] Captured response bodies: ${withBody}/${records.length}`);
    }
    console.log(`[+] Merged unique paths: ${mergedPaths.size} -> api_merged.txt`);
    console.log('[+] Detailed capture -> runtime_api.json');
  } finally {
    await browser.close();
  }
}

module.exports = {
  defaultChromium,
  loadCfg,
  cookieValue,
  neutralizeJson,
  buildOfflineResponse,
};

if (require.main === module) {
  main();
}
