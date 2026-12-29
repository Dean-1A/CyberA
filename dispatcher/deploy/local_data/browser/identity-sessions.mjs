// Credential boundary: no traffic scan, domain inference, or last-Cookie selection.
import fs from 'node:fs/promises';
import path from 'node:path';
import {randomBytes, randomUUID, createHash} from 'node:crypto';
import {runtimeIdentity} from './browser-identity.mjs';
import {playwright} from './trusted-state.mjs';
import {CALL_TIMEOUT_MS, deadline, isRecord, BrowserServiceError} from './browser-service-protocol.mjs';
const fail = code => { throw new BrowserServiceError(code); };
export function origin(value) {
  let url;
  try { url = new URL(value); } catch { fail('invalid_request'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) fail('invalid_request');
  return url.origin;
}
const digest = value => createHash('sha256').update(value).digest('hex');
// `expected` is the identity text an operator typed, so a numeric or boolean id in the
// body (`{"user": {"id": 42}}`) matches its decimal text. Objects, arrays and null never match.
export function identityEquals(value, expected) {
  return typeof value === 'string' ? value === expected
    : (typeof value === 'number' && Number.isFinite(value)) || typeof value === 'boolean' ? String(value) === expected
    : false;
}
function pointerMatches(body, pointer, expected) {
  try {
    for (const name of pointer.split('/').slice(1)) body = body?.[name.replaceAll('~1', '/').replaceAll('~0', '~')];
    return identityEquals(body, expected);
  } catch { return false; }
}
export function isReadOnlyGraphQL(query) {
  if (typeof query !== 'string' || !query.trim() || query.length > 4096) return false;
  const stripped = query
    .replace(/"""[\s\S]*?"""/g, '""')
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/#[^\r\n]*/g, '');
  return !/\b(?:mutation|subscription)\b/i.test(stripped) && stripped.includes('{') && stripped.includes('}');
}
export function validateBaseline(args) {
  const allowed = new Set(['kind', 'url', 'pointer', 'expected', 'query', 'variables', 'role_pointer', 'expected_role', 'bearer']);
  if (!isRecord(args) || Object.keys(args).some(key => !allowed.has(key))
      || typeof args.url !== 'string' || args.url.length > 2048) fail('invalid_request');
  const site = origin(args.url);
  const kind = args.kind ?? 'json_pointer';
  if (!['json_pointer', 'html_text', 'graphql_post'].includes(kind)
      || typeof args.expected !== 'string' || !args.expected || args.expected.length > 256) fail('invalid_request');
  if (kind === 'html_text') {
    if (args.pointer !== undefined || args.role_pointer !== undefined) fail('invalid_request');
  } else if (typeof args.pointer !== 'string' || !args.pointer.startsWith('/') || args.pointer.length > 256) {
    fail('invalid_request');
  }
  if (kind === 'graphql_post') {
    if (!isReadOnlyGraphQL(args.query)
        || (args.variables !== undefined && (!isRecord(args.variables) || JSON.stringify(args.variables).length > 4096))) fail('invalid_request');
  } else if (args.query !== undefined || args.variables !== undefined) {
    fail('invalid_request');
  }
  if (args.expected_role !== undefined) {
    if (typeof args.expected_role !== 'string' || !args.expected_role || args.expected_role.length > 256) fail('invalid_request');
    if (kind !== 'html_text' && (typeof args.role_pointer !== 'string' || !args.role_pointer.startsWith('/') || args.role_pointer.length > 256)) fail('invalid_request');
  } else if (args.role_pointer !== undefined) {
    fail('invalid_request');
  }
  if (args.bearer && (!isRecord(args.bearer) || !['local', 'session'].includes(args.bearer.storage)
      || typeof args.bearer.key !== 'string' || !args.bearer.key || args.bearer.key.length > 256)) fail('invalid_request');
  const baseline = {
    ...(kind !== 'json_pointer' ? {kind} : {}),
    url: args.url,
    ...(args.pointer !== undefined ? {pointer: args.pointer} : {}),
    expected: args.expected,
    ...(args.query !== undefined ? {query: args.query} : {}),
    ...(args.variables !== undefined ? {variables: args.variables} : {}),
    ...(args.role_pointer !== undefined ? {role_pointer: args.role_pointer} : {}),
    ...(args.expected_role !== undefined ? {expected_role: args.expected_role} : {}),
    ...(args.bearer ? {bearer: args.bearer} : {}),
  };
  return {site, baseline};
}
export function evaluateBaseline(status, text, baseline) {
  if (status < 200 || status >= 300 || typeof text !== 'string') return 'unverified';
  const kind = baseline.kind ?? 'json_pointer';
  if (kind === 'html_text') {
    if (!text.includes(baseline.expected)) return 'unverified';
    if (baseline.expected_role && !text.includes(baseline.expected_role)) return 'degraded';
    return 'ok';
  }
  let parsed;
  try { parsed = JSON.parse(text); } catch { return 'unverified'; }
  if (!pointerMatches(parsed, baseline.pointer, baseline.expected)) return 'unverified';
  if (baseline.expected_role && !pointerMatches(parsed, baseline.role_pointer, baseline.expected_role)) return 'degraded';
  return 'ok';
}
function policySites(policy) {
  if (!isRecord(policy) || origin(policy.site) !== policy.site) fail('invalid_request');
  if (policy.sites === undefined) return [policy.site];
  if (!Array.isArray(policy.sites) || !policy.sites.length || policy.sites.length > 32
      || policy.sites.some(site => origin(site) !== site) || !policy.sites.includes(policy.site)) fail('invalid_request');
  return [...new Set(policy.sites)];
}
// Cookie header for one request URL from a Playwright storageState jar (RFC 6265
// domain, path, secure and expiry matching). Partitioned cookies never match.
export function cookieHeader(cookies, url) {
  const target = new URL(url), host = target.hostname.toLowerCase(), now = Date.now() / 1000;
  const requestPath = target.pathname || '/';
  return cookies.filter(cookie => {
    if (cookie.partitionKey) return false;
    const domain = String(cookie.domain || '').toLowerCase(), bare = domain.replace(/^\./, '');
    const domainOk = domain.startsWith('.') ? host === bare || host.endsWith('.' + bare) : host === bare;
    const cookiePath = cookie.path || '/';
    const pathOk = requestPath === cookiePath || (requestPath.startsWith(cookiePath)
      && (cookiePath.endsWith('/') || requestPath[cookiePath.length] === '/'));
    const live = cookie.expires === undefined || cookie.expires < 0 || cookie.expires > now;
    return domainOk && pathOk && live && (!cookie.secure || target.protocol === 'https:');
  }).sort((a, b) => (b.path || '/').length - (a.path || '/').length)
    .map(cookie => `${cookie.name}=${cookie.value}`).join('; ');
}
// Gateway injection grants: an opaque token bound to one Run attempt and one
// identity version. Only its digest is kept; release or restart revokes it.
export const GATEWAY_HEADER = 'X-CyberAgent-Identity';
export const GATEWAY_GRANT_SECONDS = 900;
export const MAX_GATEWAY_GRANTS = 16;
// Request history is bounded per grant (Run attempt), never globally: a release
// drops the whole grant, so a long-lived browser service never exhausts itself by rotation.
export const MAX_GRANT_REQUESTS = 512;
export const MAX_GRANT_MEMO_BYTES = 64 * 1024 * 1024;
// Retired markers only need to outlive any plausible late request for a grant.
export const RETIRED_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const SWEEP_INTERVAL_MS = 24 * 60 * 60 * 1000;
export class IdentitySessions {
  constructor(service, {env = process.env, capacity = 4, maxRequests = MAX_GRANT_REQUESTS,
      maxMemoBytes = MAX_GRANT_MEMO_BYTES, retiredTtlMs = RETIRED_TTL_MS} = {}) {
    this.service = service; this.env = env; this.capacity = capacity;
    this.maxRequests = maxRequests; this.maxMemoBytes = maxMemoBytes; this.retiredTtlMs = retiredTtlMs;
    this.experiments = new Map();
    // grant key -> {receipts: Map(request_id -> {hash, promise}), memoBytes, inflight: Set}
    this.grants = new Map();
    this.retired = new Map(); this.sweeps = new Map();
    this.gatewayGrants = new Map(); // sha256(token) -> grant
  }
  // Trusted (Dispatcher-only) lookup for the recording gateway. Returns the
  // credentials for this exact URL; never reachable from the Worker endpoint.
  async inject(project, args) {
    if (!isRecord(args) || Object.keys(args).some(key => !['token', 'url'].includes(key))
        || typeof args.token !== 'string' || typeof args.url !== 'string') fail('invalid_request');
    const key = digest(args.token), grant = this.gatewayGrants.get(key);
    if (!grant || grant.project_id !== project) fail('not_holder');
    if (grant.expires_at <= Date.now() / 1000 || this.retired.has(JSON.stringify([grant.run_id, grant.attempt]))) {
      this.gatewayGrants.delete(key); fail('not_holder');
    }
    if (origin(args.url) !== grant.site) fail('identity_scope');
    const snapshot = await this.snapshot(project, {site: grant.site, accounts: [grant.account]}, grant);
    if (!snapshot.http_portable) fail('identity_nonportable');
    return {run_id: grant.run_id, attempt: grant.attempt, site: grant.site, account: grant.account,
      version: grant.version, expires_at: grant.expires_at,
      cookie: cookieHeader(snapshot.state.cookies, args.url), authorization: snapshot.authorization ?? null};
  }
  directory(project) {
    return path.join(runtimeIdentity({...this.env, AGENT_DISPATCHER_RUN_ID: project + '/browser/execute/service'}).home, 'identities');
  }
  async write(project, file, data) {
    const directory = this.directory(project);
    await fs.mkdir(directory, {recursive: true, mode: 0o700});
    const temp = path.join(directory, randomUUID() + '.tmp');
    await fs.writeFile(temp, JSON.stringify(data), {mode: 0o600, flag: 'wx'});
    await fs.rename(temp, path.join(directory, file));
  }
  async read(project, file) {
    try { return JSON.parse(await fs.readFile(path.join(this.directory(project), file), 'utf8')); }
    catch { fail('identity_unverified'); }
  }
  head(site, account) { return `head-${digest(site + '\0' + account)}.json`; }
  metadata(snapshot) {
    const b = snapshot.baseline;
    return {project_id: snapshot.project_id, site: snapshot.site, account: snapshot.account,
      version: snapshot.version, source: snapshot.state.source, baseline: {
        ...(b.kind && b.kind !== 'json_pointer' ? {kind: b.kind} : {}),
        url: b.url,
        ...(b.pointer !== undefined ? {pointer: b.pointer} : {}),
        expected: b.expected,
        ...(b.role_pointer !== undefined ? {role_pointer: b.role_pointer} : {}),
        ...(b.expected_role !== undefined ? {expected_role: b.expected_role} : {}),
      }, created_at: snapshot.created_at,
      http_portable: snapshot.http_portable, browser_portable: snapshot.browser_portable};
  }
  async publish(project, account, args, backend) {
    const {site, baseline} = validateBaseline(args);
    const state = await backend.captureIdentity(site, baseline);
    let authorization;
    if (baseline.bearer) {
      const value = baseline.bearer.storage === 'session' ? state.sessions[site]?.[baseline.bearer.key]
        : state.origins.find(item => item.origin === site)?.localStorage.find(item => item.name === baseline.bearer.key)?.value;
      if (!value || /[\r\n]/.test(value)) fail('identity_unverified');
      authorization = 'Bearer ' + value;
    }
    const snapshot = {project_id: project, site, account, version: randomUUID(), baseline, state, authorization,
      created_at: new Date().toISOString(), http_portable: false,
      browser_portable: !state.cookies.some(cookie => cookie.partitionKey) && !state.origins.some(item => item.indexedDB?.length)};
    snapshot.http_portable = await this.checkHTTP(snapshot);
    await this.write(project, snapshot.version + '.json', snapshot);
    await this.write(project, this.head(site, account), {version: snapshot.version});
    return this.metadata(snapshot);
  }
  async snapshot(project, policy, args) {
    const sites = policySites(policy);
    if (!policy.accounts.includes(args.account) || !sites.includes(args.site)
        || !/^[a-f0-9-]{36}$/.test(args.version ?? '')) fail('invalid_request');
    const head = await this.read(project, this.head(args.site, args.account));
    if (head.version !== args.version) fail('identity_stale');
    const value = await this.read(project, args.version + '.json');
    if (value.project_id !== project || value.site !== args.site || value.account !== args.account || value.version !== args.version) fail('identity_unverified');
    return value;
  }
  async probeBaseline(context, snapshot) {
    const b = snapshot.baseline;
    const response = (b.kind ?? 'json_pointer') === 'graphql_post'
      ? await context.post(b.url, {
          maxRedirects: 0, maxRetries: 0, failOnStatusCode: false,
          headers: {'Content-Type': 'application/json', Origin: snapshot.site, Referer: snapshot.site + '/'},
          data: JSON.stringify(b.variables ? {query: b.query, variables: b.variables} : {query: b.query}),
        })
      : await context.get(b.url, {maxRedirects: 0, maxRetries: 0, failOnStatusCode: false});
    const bytes = await response.body();
    if (bytes.length > 512 * 1024) fail('message_too_large');
    const body = bytes.toString('utf8');
    return {status: response.status(), body, outcome: evaluateBaseline(response.status(), body, b)};
  }
  // The browser service's own read-only baseline requests (publish and grant checks). The
  // Agent never sends a request with these credentials and never sees them.
  async api(snapshot, url, verify = false) {
    if (origin(url) !== snapshot.site) fail('identity_scope');
    const context = await playwright().request.newContext({
      storageState: {cookies: snapshot.state.cookies, origins: []},
      extraHTTPHeaders: snapshot.authorization ? {Authorization: snapshot.authorization} : {},
      proxy: this.env.HTTPS_PROXY || this.env.https_proxy ? {server: this.env.HTTPS_PROXY || this.env.https_proxy} : undefined,
      ignoreHTTPSErrors: false, timeout: 15000,
    });
    try {
      if (verify) {
        const probe = await this.probeBaseline(context, snapshot);
        if (probe.outcome === 'degraded') fail('identity_degraded');
        if (probe.outcome !== 'ok') fail('identity_unverified');
        // Credential rotation is not silently published as another state version.
        const state = await context.storageState();
        const before = JSON.stringify(snapshot.state.cookies.map(({name, value, domain, path}) => ({name, value, domain, path})).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b))));
        const after = JSON.stringify(state.cookies.map(({name, value, domain, path}) => ({name, value, domain, path})).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b))));
        if (before !== after) fail('identity_stale');
        if (url === snapshot.baseline.url) return {status: probe.status, body: probe.body};
      }
      const response = await context.get(url, {maxRedirects: 0, maxRetries: 0, failOnStatusCode: false});
      const bytes = await response.body();
      if (bytes.length > 512 * 1024) fail('message_too_large');
      return {status: response.status(), body: bytes.toString('utf8')};
    } finally { await context.dispose(); }
  }
  async checkHTTP(snapshot) {
    if (origin(snapshot.baseline.url) !== snapshot.site) return false;
    let context;
    try {
      context = await playwright().request.newContext({
        storageState: {cookies: snapshot.state.cookies, origins: []},
        extraHTTPHeaders: snapshot.authorization ? {Authorization: snapshot.authorization} : {},
        proxy: this.env.HTTPS_PROXY || this.env.https_proxy ? {server: this.env.HTTPS_PROXY || this.env.https_proxy} : undefined,
        ignoreHTTPSErrors: false, timeout: 15000,
      });
      const probe = await this.probeBaseline(context, snapshot);
      return probe.outcome === 'ok';
    } catch { return false; }
    finally { await context?.dispose(); }
  }
  grantDirectory(project, grant) { return path.join(this.directory(project), 'grants', digest(grant)); }
  async sweep(project) {
    const directory = this.directory(project), cutoff = Date.now() - this.retiredTtlMs;
    const stale = async (target, recursive) => {
      try { if ((await fs.stat(target)).mtimeMs < cutoff) await fs.rm(target, {recursive, force: true}); } catch { /* best effort */ }
    };
    for (const [grant, at] of this.retired) if (at < cutoff) this.retired.delete(grant);
    let names = [];
    try { names = await fs.readdir(directory); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    for (const name of names) if (/^(retired|receipt)-[a-f0-9]{64}\.json$/.test(name)) await stale(path.join(directory, name), false);
    // A grant directory with no live in-memory grant and no activity is an orphan of a crashed Run.
    const live = new Set([...this.grants.keys()].map(digest));
    try {
      for (const name of await fs.readdir(path.join(directory, 'grants'))) {
        if (!live.has(name)) await stale(path.join(directory, 'grants', name), true);
      }
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  sweepIfDue(project) {
    let state = this.sweeps.get(project);
    if (state?.promise) return state.promise;
    if (state && Date.now() - state.at < SWEEP_INTERVAL_MS) return Promise.resolve();
    state = {at: Date.now(), promise: null};
    state.promise = this.sweep(project).catch(() => {}).finally(() => { state.promise = null; });
    this.sweeps.set(project, state);
    return state.promise;
  }
  async reserve(c, hash) {
    await this.sweepIfDue(c.project_id);
    const directory = this.directory(c.project_id);
    await fs.mkdir(directory, {recursive: true, mode: 0o700});
    const grant = JSON.stringify([c.run_id, c.attempt]);
    try {
      await fs.access(path.join(directory, 'retired-' + digest(grant) + '.json'));
      fail('not_holder');
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const receipts = this.grantDirectory(c.project_id, grant);
    await fs.mkdir(receipts, {recursive: true, mode: 0o700});
    const file = path.join(receipts, 'receipt-' + digest(c.request_id) + '.json');
    let handle;
    try {
      handle = await fs.open(file, 'wx', 0o600);
      await handle.writeFile(JSON.stringify({hash}));
      await handle.sync();
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const prior = JSON.parse(await fs.readFile(file, 'utf8'));
      fail(prior.hash === hash ? 'result_unknown' : 'request_conflict');
    } finally { await handle?.close(); }
    if (this.retired.has(grant)) fail('not_holder');
  }
  async dispatch(c) {
    const args = c.arguments;
    const allowed = new Set(['policy', 'action', 'site', 'account', 'version', 'experiment', 'code']);
    if (Object.keys(args).some(key => !allowed.has(key))) fail('invalid_request');
    const policy = args.policy;
    const sites = policySites(policy);
    if (!Array.isArray(policy.accounts)
        || !policy.accounts.every(account => ['A', 'B'].includes(account))) fail('invalid_request');
    if (!c.request_id) fail('invalid_request');
    const grantKey = JSON.stringify([c.run_id, c.attempt]);
    const hash = digest(JSON.stringify(args));
    // A released grant answers nothing, not even a memoized receipt.
    if (this.retired.has(grantKey)) fail('not_holder');
    let grant = this.grants.get(grantKey);
    const prior = grant?.receipts.get(c.request_id);
    if (prior) { if (hash !== prior.hash) fail('request_conflict'); return prior.promise; }
    if (grant && (grant.receipts.size >= this.maxRequests || grant.memoBytes >= this.maxMemoBytes)) fail('request_limit');
    if (!grant) { grant = {receipts: new Map(), memoBytes: 0, inflight: new Set()}; this.grants.set(grantKey, grant); }
    // Retain a failed/unknown receipt as well. Never replay a target action.
    const work = this.reserve(c, hash).then(() => this.perform(c, policy, sites));
    const inflight = grant.inflight;
    inflight.add(work);
    work.then(() => inflight.delete(work), () => inflight.delete(work));
    const promise = deadline(work, CALL_TIMEOUT_MS, 'result_unknown').then(result => {
      grant.memoBytes += Buffer.byteLength(JSON.stringify(result)); return result;
    }, error => {
      if (args.action === 'call') {
        const experiment = this.experiments.get(args.experiment);
        if (experiment) experiment.failed = true;
      }
      throw error;
    });
    grant.receipts.set(c.request_id, {hash, promise});
    return promise;
  }
  async perform(c, policy, sites = policySites(policy)) {
    const args = c.arguments;
    if (args.action === 'list') {
      if (args.site !== undefined && !sites.includes(args.site)) fail('identity_scope');
      const targetSites = args.site !== undefined ? [args.site] : sites;
      const sessions = [];
      for (const site of targetSites) {
        for (const account of policy.accounts) {
          try {
            const head = await this.read(c.project_id, this.head(site, account));
            const snapshot = await this.read(c.project_id, head.version + '.json');
            sessions.push(this.metadata(snapshot));
          } catch (error) { if (error.code !== 'identity_unverified') throw error; }
        }
      }
      return {sessions};
    }
    if (args.action === 'close' || args.action === 'call') {
      const experiment = this.experiments.get(args.experiment);
      if (!experiment || experiment.run_id !== c.run_id || experiment.attempt !== c.attempt) fail('not_holder');
      if (experiment.pending) fail('browser_busy');
      experiment.pending = true;
      try {
        if (args.action === 'close') {
          if (experiment.live) await experiment.release();
          else await experiment.backend.close();
          this.experiments.delete(args.experiment);
          return {closed: true};
        }
        if (experiment.failed) fail('result_unknown');
        if (experiment.snapshot) await this.snapshot(c.project_id, policy, experiment.snapshot);
        try { return experiment.live ? await experiment.call(args.code, c.request_id) : await experiment.backend.call('browser', {code: args.code}, c.request_id, 40000); }
        catch (error) { experiment.failed = true; throw error; }
      } finally { experiment.pending = false; }
    }
    const anonymous = args.account === 'anonymous';
    const targetSite = args.site ?? policy.site;
    if (!sites.includes(targetSite)) fail('identity_scope');
    const snapshot = anonymous ? {site: targetSite, state: {cookies: [], origins: [], sessions: {}}}
      : await this.snapshot(c.project_id, policy, {...args, site: targetSite});
    if (args.action === 'gateway_grant') {
      if (anonymous) fail('invalid_request');
      if (!snapshot.http_portable) fail('identity_nonportable');
      await this.api(snapshot, snapshot.baseline.url, true); // fails closed: identity_unverified/degraded/stale
      const mine = [...this.gatewayGrants.values()].filter(item => item.run_id === c.run_id && item.attempt === c.attempt);
      if (mine.length >= MAX_GATEWAY_GRANTS) fail('request_limit');
      const token = 'cai_' + randomBytes(32).toString('base64url');
      const expires_at = Math.floor(Date.now() / 1000) + GATEWAY_GRANT_SECONDS;
      this.gatewayGrants.set(digest(token), {project_id: c.project_id, run_id: c.run_id, attempt: c.attempt,
        site: snapshot.site, account: snapshot.account, version: snapshot.version, expires_at});
      return {header: GATEWAY_HEADER, value: token, expires_at, identity: this.metadata(snapshot)};
    }
    if (args.action === 'live_open') {
      if (anonymous || this.service.lease) fail('browser_busy');
      const lane = this.service.lane(args.account);
      if (lane.lease) fail('browser_busy');
      const id = randomUUID();
      const grant = {project_id: c.project_id, run_id: c.project_id + '/live/' + args.account + '/' + id, attempt: c.attempt};
      const claim = await lane.dispatch({...grant, operation: 'claim'});
      if (!claim.ok) fail(claim.error.code);
      const epoch = claim.result.epoch;
      const release = async () => {
        const receipt = await lane.dispatch({...grant, operation: 'release', epoch});
        if (!receipt.ok) fail(receipt.error.code);
      };
      const experiment = {live: true, release, run_id: c.run_id, attempt: c.attempt,
        snapshot: {...args, site: targetSite}, pending: true, failed: true, call: async (code, request_id) => {
          const receipt = await lane.dispatch({...grant, epoch, operation: 'call', request_id,
            arguments: {account: args.account, tool: 'browser', arguments: {code}}});
          if (!receipt.ok) fail(receipt.error.code);
          return receipt.result;
        }};
      this.experiments.set(id, experiment);
      try {
        const backend = await lane.backend(args.account);
        if (!await backend.baseline(snapshot.baseline)) fail('identity_unverified');
        experiment.failed = false;
        return {experiment: id, identity: this.metadata(snapshot), live: true};
      } catch (error) {
        await release(); // Keep the entry when closure is unconfirmed.
        this.experiments.delete(id);
        throw error;
      } finally { experiment.pending = false; }
    }
    if (args.action !== 'open') fail('invalid_request');
    if (!anonymous && !snapshot.browser_portable) fail('identity_nonportable');
    if (this.experiments.size >= this.capacity) fail('browser_busy');
    const id = randomUUID();
    const experiment = {backend: null, run_id: c.run_id, attempt: c.attempt,
      snapshot: anonymous ? null : {...args, site: targetSite}, pending: true, failed: true};
    // Reserve capacity and retain the backend before navigation or verification.
    this.experiments.set(id, experiment);
    try {
      const backend = await this.service.backendFactory({project_id: c.project_id, account: anonymous ? 'A' : args.account,
        session_id: 'experiment-' + id, isolated_id: id, state: snapshot.state});
      experiment.backend = backend;
      await backend.navigate(anonymous ? targetSite : snapshot.baseline.url);
      if (!anonymous && !await backend.baseline(snapshot.baseline)) fail('identity_unverified');
      experiment.failed = false;
      return {experiment: id, identity: anonymous ? {site: targetSite, account: 'anonymous'} : this.metadata(snapshot)};
    } catch (error) {
      if (experiment.backend) await experiment.backend.close();
      this.experiments.delete(id); // Failed closure leaves this entry for release().
      throw error;
    } finally { experiment.pending = false; }
  }

  async close() {
    const grants = new Map([...this.experiments.values()].map(item => [JSON.stringify([item.run_id, item.attempt]), item]));
    for (const grant of this.grants.keys()) {
      const [run_id, attempt] = JSON.parse(grant); grants.set(grant, {run_id, attempt});
    }
    for (const item of grants.values()) await this.release(item.run_id, item.attempt);
  }
  async release(run_id, attempt) {
    const grant = JSON.stringify([run_id, attempt]), project = run_id.split('/')[0];
    this.retired.set(grant, Date.now());
    for (const [key, item] of this.gatewayGrants) if (item.run_id === run_id && item.attempt === attempt) this.gatewayGrants.delete(key);
    await this.write(project, 'retired-' + digest(grant) + '.json', {retired: true});
    const record = this.grants.get(grant);
    await Promise.allSettled([...(record?.inflight ?? [])]);
    // Only the tiny retired marker keeps rejecting this grant. Drop its receipts and
    // memoized results (memory and disk); nothing can reach them once retired.
    this.grants.delete(grant);
    await fs.rm(this.grantDirectory(project, grant), {recursive: true, force: true});
    for (const [id, experiment] of this.experiments) {
      if (experiment.run_id === run_id && experiment.attempt === attempt) {
        if (experiment.pending) fail('release_pending');
        if (experiment.live) await experiment.release();
        else await experiment.backend.close();
        this.experiments.delete(id);
      }
    }
    await this.sweepIfDue(project);
  }
}
