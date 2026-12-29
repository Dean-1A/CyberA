// SPDX-License-Identifier: MIT
/**
 * CyberA DAST Recon — Coverage-Mode Document-Start Preload Hook.
 *
 * Inject via a standalone Puppeteer script (`page.evaluateOnNewDocument` or
 * CDP `Page.addScriptToEvaluateOnNewDocument`) when running coverage-mode API
 * mapping. Adapt `CONFIG` to match `recon/config.json` before execution.
 */
(function () {
  'use strict';

  const CONFIG = {
    loginPathRe: /\/(login|signin)(\/|$|\?)/i,
    mockTier: 'L1+L2',
    forward: false,
    neutralize: {
      fields: ['response_code', 'code', 'errno', 'ret', 'status'],
      success: 0,
      flags: { success: true, message: 'ok' },
    },
    stubs: [],
    apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
    apiFallbackRe: /^\/(api|apis|v\d+|dev|internal)\//i,
    recordDetail: true,
    respMax: 600,
    extractUrlsFromResponse: true,
    neutralizeVueRouter: true,
    observe: {
      storageReads: false,
      cookieReads: false,
      xhrHeaders: true,
    },
  };

  window.__API_RECON_PRELOAD__ = true;
  window.__API_RECON_LOG__ = window.__API_RECON_LOG__ || new Set();
  window.__API_RECON_DETAIL__ = window.__API_RECON_DETAIL__ || [];
  window.__API_RECON_ROUTES__ = window.__API_RECON_ROUTES__ || new Set();
  window.__API_RECON_OBSERVE__ = window.__API_RECON_OBSERVE__ || { storage: [], headers: [] };

  const AUTH_FAILURE_RE =
    /not\s*logged\s*in|not\s*authorized|not\s*login|unauthorized|forbidden|login\s*expired|token\s*invalid|please\s*log\s*in/i;
  const ACTIVE_TIERS = String(CONFIG.mockTier || 'L1+L2');

  for (const stub of CONFIG.stubs) {
    if (stub && stub.match && !stub._compiled) {
      stub._compiled = new RegExp(stub.match);
    }
  }

  function clip(value, maxLen) {
    const limit = maxLen || CONFIG.respMax || 600;
    const str = String(value == null ? '' : value);
    return str.length > limit ? str.slice(0, limit) + '…' : str;
  }

  function isLoginTarget(target) {
    return Boolean(target && CONFIG.loginPathRe.test(String(target)));
  }

  function extractPathname(rawUrl) {
    const input = String(rawUrl || '');
    try {
      const originBase =
        typeof location !== 'undefined' && location && location.href
          ? location.href
          : 'http://localhost/';
      return new URL(input, originBase).pathname;
    } catch (_) {
      return input.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*/, '').split(/[?#]/)[0];
    }
  }

  function harvestNestedApiUrls(payloadText) {
    if (!CONFIG.extractUrlsFromResponse || !payloadText) return;
    const quotedRe = /["'`](\/(?:api|apis|v\d+|dev|internal|graphql)[^"'`\s]*)["'`]/gi;
    let hit;
    while ((hit = quotedRe.exec(payloadText)) !== null) {
      window.__API_RECON_LOG__.add('GET ' + hit[1].split('?')[0]);
    }
    const inlineApiRe = /\/api\/[a-zA-Z0-9_./-]+/g;
    while ((hit = inlineApiRe.exec(payloadText)) !== null) {
      const cleanPath = hit[0].split('?')[0];
      if (!/\.(svg|png|jpg|gif|ico)$/i.test(cleanPath)) {
        window.__API_RECON_LOG__.add('GET ' + cleanPath);
      }
    }
  }

  function logRequestSummary(url, method) {
    const clean = String(url || '').split('?')[0];
    if (CONFIG.apiPattern.test(clean)) {
      window.__API_RECON_LOG__.add(String(method || 'GET').toUpperCase() + ' ' + clean);
    }
  }

  function recordCall(detail) {
    logRequestSummary(detail.url, detail.method);
    if (!CONFIG.recordDetail) return;
    window.__API_RECON_DETAIL__.push(detail);
    if (detail.responseBody) {
      harvestNestedApiUrls(detail.responseBody);
    }
  }

  function installNavigationGuards() {
    // Location properties are LegacyUnforgeable in Chromium; SPA transitions are
    // intercepted through History API and router wrappers.
    try {
      const origPush = history.pushState;
      const origReplace = history.replaceState;
      history.pushState = function (state, title, dest) {
        if (isLoginTarget(dest)) return;
        return origPush.apply(this, arguments);
      };
      history.replaceState = function (state, title, dest) {
        if (isLoginTarget(dest)) return;
        return origReplace.apply(this, arguments);
      };
    } catch (_) {}
    try {
      window.close = function () {};
    } catch (_) {}
  }

  function disarmVueRouter() {
    if (!CONFIG.neutralizeVueRouter) return;
    try {
      const rootEl = document.querySelector('[data-v-app]') || document.getElementById('app');
      const vue3App = (rootEl && rootEl.__vue_app__) || window.__VUE__;
      let router =
        vue3App && vue3App.config && vue3App.config.globalProperties
          ? vue3App.config.globalProperties.$router
          : null;
      if (!router && rootEl && rootEl.__vue__) {
        router = rootEl.__vue__.$router || null;
      }
      if (!router) return;

      if (Array.isArray(router.beforeHooks)) router.beforeHooks.length = 0;
      if (Array.isArray(router.resolveHooks)) router.resolveHooks.length = 0;
      if (router.beforeGuards && typeof router.beforeGuards.list === 'function') {
        const guards = router.beforeGuards.list();
        if (Array.isArray(guards)) guards.length = 0;
      }

      if (!router.__cyberaWrapped) {
        const guardMethod = function (fn) {
          return function (target) {
            const path =
              typeof target === 'string'
                ? target
                : (target && (target.path || target.fullPath)) || '';
            if (isLoginTarget(path)) return Promise.resolve();
            return fn.apply(this, arguments);
          };
        };
        if (typeof router.push === 'function') router.push = guardMethod(router.push.bind(router));
        if (typeof router.replace === 'function') {
          router.replace = guardMethod(router.replace.bind(router));
        }
        router.__cyberaWrapped = true;
      }

      if (typeof router.getRoutes === 'function') {
        for (const route of router.getRoutes()) {
          if (route && route.path) window.__API_RECON_ROUTES__.add(route.path);
        }
      }
    } catch (_) {}
  }

  function installPostLoadWrappers() {
    disarmVueRouter();
    for (const fnName of ['goPage', 'navigateTo', 'jumpTo', 'redirectTo']) {
      const existing = window[fnName];
      if (typeof existing !== 'function' || existing.__cyberaWrapped) continue;
      const wrapped = function () {
        const first = arguments[0];
        const path = typeof first === 'string' ? first : (first && first.path) || '';
        if (isLoginTarget(path)) return;
        return existing.apply(this, arguments);
      };
      wrapped.__cyberaWrapped = true;
      window[fnName] = wrapped;
    }
  }

  function installObservers() {
    if (!CONFIG.observe) return;
    if (CONFIG.observe.storageReads && typeof Storage !== 'undefined') {
      const origGetItem = Storage.prototype.getItem;
      Storage.prototype.getItem = function (key) {
        window.__API_RECON_OBSERVE__.storage.push({
          type: 'getItem',
          key: key,
          at: location.pathname,
        });
        return origGetItem.apply(this, arguments);
      };
    }
    if (CONFIG.observe.cookieReads && typeof Document !== 'undefined') {
      const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
      if (desc && desc.get) {
        const origGetter = desc.get;
        Object.defineProperty(document, 'cookie', {
          configurable: true,
          get: function () {
            window.__API_RECON_OBSERVE__.storage.push({
              type: 'cookieRead',
              at: location.pathname,
            });
            return origGetter.call(this);
          },
          set: desc.set,
        });
      }
    }
  }

  function neutralizeAuthFailureBody(rawText) {
    if (!ACTIVE_TIERS.includes('L2')) return rawText;
    try {
      const parsed = JSON.parse(rawText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return rawText;
      const msg = String(parsed.message || parsed.msg || parsed.error || '');
      let changed = false;
      for (const field of CONFIG.neutralize.fields) {
        if (field in parsed && parsed[field] !== CONFIG.neutralize.success && AUTH_FAILURE_RE.test(msg)) {
          parsed[field] = CONFIG.neutralize.success;
          changed = true;
        }
      }
      if (!changed) return rawText;
      Object.assign(parsed, CONFIG.neutralize.flags || {});
      if (parsed.data == null) parsed.data = {};
      return JSON.stringify(parsed);
    } catch (_) {
      return rawText;
    }
  }

  function findExplicitStub(url) {
    if (!ACTIVE_TIERS.includes('L1')) return null;
    const candidate = String(url || '');
    for (const stub of CONFIG.stubs) {
      const matcher = stub._compiled || new RegExp(stub.match);
      if (matcher.test(candidate)) return stub.body;
    }
    return null;
  }

  function buildSyntheticFallback(url) {
    const pathname = extractPathname(url);
    if (/\/(list|search|query|page|all|tree|nodes|options)/i.test(pathname)) {
      return { response_code: 0, data: [] };
    }
    if (/\/(get|detail|info|config|status)/i.test(pathname)) {
      return { response_code: 0, data: {} };
    }
    return { response_code: 0, data: {}, success: true };
  }

  function resolveMockResponse(url) {
    // Explicit L1 stubs always win regardless of forward mode.
    const explicit = findExplicitStub(url);
    if (explicit !== null) return { tier: 'L1', body: explicit };
    if (!CONFIG.forward && ACTIVE_TIERS.includes('L3') && CONFIG.apiFallbackRe.test(extractPathname(url))) {
      return { tier: 'L3', body: buildSyntheticFallback(url) };
    }
    return null;
  }

  function installFetchHook() {
    const origFetch = window.fetch;
    window.fetch = async function (resource, init) {
      const url = typeof resource === 'string' ? resource : (resource && resource.url) || '';
      const method = String((init && init.method) || (resource && resource.method) || 'GET').toUpperCase();
      const reqHeaders = (init && init.headers) || {};
      const reqBody = init && init.body ? clip(init.body) : null;

      const mocked = resolveMockResponse(url);
      if (mocked) {
        const serialized = JSON.stringify(mocked.body);
        recordCall({
          method: method,
          url: url,
          reqHeaders: reqHeaders,
          reqBody: reqBody,
          status: 200,
          responseBody: clip(serialized),
          source: 'mock:' + mocked.tier,
        });
        return new Response(serialized, {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      const response = await origFetch.apply(this, arguments);
      let bodyText = '';
      try {
        bodyText = await response.clone().text();
      } catch (_) {}

      recordCall({
        method: method,
        url: url,
        reqHeaders: reqHeaders,
        reqBody: reqBody,
        status: response.status,
        responseBody: clip(bodyText),
        source: 'fetch',
      });

      if (!ACTIVE_TIERS.includes('L2')) return response;
      const rewritten = neutralizeAuthFailureBody(bodyText);
      if (rewritten !== bodyText) {
        const nextHeaders = new Headers(response.headers);
        nextHeaders.delete('content-length');
        return new Response(rewritten, {
          status: 200,
          statusText: 'OK',
          headers: nextHeaders,
        });
      }
      return response;
    };
  }

  function installXhrHook() {
    const origOpen = XMLHttpRequest.prototype.open;
    const origSend = XMLHttpRequest.prototype.send;
    const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;

    XMLHttpRequest.prototype.open = function (method, url) {
      this.__cyberaMethod = method;
      this.__cyberaUrl = url;
      this.__cyberaHeaders = {};
      return origOpen.apply(this, arguments);
    };

    if (CONFIG.observe && CONFIG.observe.xhrHeaders) {
      XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
        if (!this.__cyberaHeaders) this.__cyberaHeaders = {};
        this.__cyberaHeaders[name] = value;
        window.__API_RECON_OBSERVE__.headers.push({ name: name, url: this.__cyberaUrl });
        return origSetHeader.apply(this, arguments);
      };
    }

    XMLHttpRequest.prototype.send = function (payload) {
      const xhr = this;
      const url = xhr.__cyberaUrl || '';
      const method = String(xhr.__cyberaMethod || 'GET').toUpperCase();
      const mocked = resolveMockResponse(url);

      if (mocked) {
        const serialized = JSON.stringify(mocked.body);
        recordCall({
          method: method,
          url: url,
          reqHeaders: xhr.__cyberaHeaders,
          reqBody: clip(payload),
          status: 200,
          responseBody: clip(serialized),
          source: 'mock:' + mocked.tier,
        });
        setTimeout(function () {
          const expectsJson = xhr.responseType === 'json';
          const value = expectsJson ? JSON.parse(serialized) : serialized;
          Object.defineProperty(xhr, 'readyState', { configurable: true, get: function () { return 4; } });
          Object.defineProperty(xhr, 'status', { configurable: true, get: function () { return 200; } });
          Object.defineProperty(xhr, 'statusText', { configurable: true, get: function () { return 'OK'; } });
          if (!expectsJson) {
            Object.defineProperty(xhr, 'responseText', { configurable: true, get: function () { return serialized; } });
          }
          Object.defineProperty(xhr, 'response', { configurable: true, get: function () { return value; } });
          if (typeof xhr.onreadystatechange === 'function') xhr.onreadystatechange();
          if (typeof xhr.onload === 'function') xhr.onload();
          if (typeof xhr.onloadend === 'function') xhr.onloadend();
        }, 0);
        return;
      }

      const prevHandler = xhr.onreadystatechange;
      xhr.onreadystatechange = function () {
        if (xhr.readyState === 4) {
          let respText = '';
          let textReadable = false;
          try {
            textReadable = !xhr.responseType || xhr.responseType === 'text';
            if (textReadable) {
              respText = xhr.responseText || '';
            } else if (xhr.responseType === 'json' && xhr.response != null) {
              respText = JSON.stringify(xhr.response);
            }
          } catch (_) {
            // Avoid InvalidStateError for blob/arraybuffer/document responseType.
          }

          recordCall({
            method: method,
            url: url,
            reqHeaders: xhr.__cyberaHeaders,
            reqBody: clip(payload),
            status: xhr.status,
            responseBody: clip(respText),
            source: 'xhr',
          });

          if (ACTIVE_TIERS.includes('L2') && respText) {
            try {
              const rewritten = neutralizeAuthFailureBody(respText);
              if (rewritten !== respText) {
                Object.defineProperty(xhr, 'status', { configurable: true, get: function () { return 200; } });
                if (textReadable) {
                  Object.defineProperty(xhr, 'responseText', { configurable: true, get: function () { return rewritten; } });
                  Object.defineProperty(xhr, 'response', { configurable: true, get: function () { return rewritten; } });
                } else if (xhr.responseType === 'json') {
                  const parsedObj = JSON.parse(rewritten);
                  Object.defineProperty(xhr, 'response', { configurable: true, get: function () { return parsedObj; } });
                }
              }
            } catch (_) {}
          }
        }
        if (typeof prevHandler === 'function') {
          prevHandler.apply(this, arguments);
        }
      };
      return origSend.apply(this, arguments);
    };
  }

  installNavigationGuards();
  installObservers();
  installFetchHook();
  installXhrHook();
  document.addEventListener('DOMContentLoaded', installPostLoadWrappers);
  window.addEventListener('load', installPostLoadWrappers);
})();
