import {IdentitySessions} from './identity-sessions.mjs';
import {createHash, randomUUID} from 'node:crypto';
import {CALL_TIMEOUT_MS, MAX_RESPONSE_BYTES, BrowserServiceError, SHARED_TOOLS, deadline, failure, isRecord, jsonBytes, publicFailure, success, validateCommand} from './browser-service-protocol.mjs';

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (isRecord(value)) return Object.fromEntries(Object.keys(value).sort().map(k => [k, canonical(value[k])]));
  return value;
}
// canonical() sorts keys, so extra fields hash the same wherever they are listed.
const fingerprint = (command, extra = {}) => createHash('sha256').update(JSON.stringify(canonical({operation: command.operation, ...extra, arguments: command.arguments}))).digest('hex');
const key = c => `${c.run_id}:${c.attempt}`;
const controlKey = c => JSON.stringify([c.project_id, c.run_id, c.attempt, c.request_id]);
const controlFingerprint = c => fingerprint(c, {epoch: c.epoch ?? null});
const humanActions = new Set(['screenshot', 'click', 'drag', 'type', 'press', 'scroll', 'navigate', 'publish_identity']);

const unknownCallErrors = new Set(['result_unknown', 'sdk_snippet_timeout', 'sdk_response_timeout', 'sdk_generation_lost', 'service_action_timeout']);
const sdkPhases = new Set(['prime', 'tool_run', 'followup_run', 'observe', 'human']);
const sessionId = account => 'browser-' + randomUUID() + (account === 'B' ? '-B' : '');

// One browser service per Worker environment. Healthy backends survive lease release.
// Transport deadlines never mark a still-running action as drained.
export class BrowserService {
  constructor({backendFactory, actionTimeoutMs = CALL_TIMEOUT_MS, drainTimeoutMs = CALL_TIMEOUT_MS, maxRequests = 512, maxMemoBytes = 64 * 1024 * 1024, maxControlReceipts = 512, controlReceiptTtlMs = 3_600_000, epochFactory = randomUUID, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout, log = event => console.error(JSON.stringify(event))} = {}) {
    if (typeof backendFactory !== 'function') throw new TypeError('backendFactory required');
    this.lanes = new Map();
    this.laneRuns = new Map();
    this.backendFactory = backendFactory;
    this.actionTimeoutMs = actionTimeoutMs;
    this.drainTimeoutMs = drainTimeoutMs;
    this.maxRequests = maxRequests;
    this.maxMemoBytes = maxMemoBytes;
    this.maxControlReceipts = maxControlReceipts;
    this.identities = new IdentitySessions(this, {maxRequests, maxMemoBytes});
    this.controlReceiptTtlMs = controlReceiptTtlMs;
    this.controlReceipts = new Map();
    this.attempts = new Map();
    this.epochFactory = epochFactory;
    this.now = now;
    this.setTimer = setTimer;
    this.clearTimer = clearTimer;
    this.log = log;
    this.project = null;
    const firstSession = sessionId('A');
    this.sessionIds = {A: firstSession, B: firstSession + '-B'};
    this.lease = null;
    this.backends = new Map();
    this.tail = Promise.resolve();
    this.retired = new Set();
    this.closing = false;
    this.closePromise = null;
  }

  lane(account) {
    if (!this.lanes.has(account)) {
      const lane = new BrowserService({backendFactory: identity => this.backendFactory({...identity, account}),
        actionTimeoutMs: this.actionTimeoutMs, drainTimeoutMs: this.drainTimeoutMs,
        maxRequests: this.maxRequests, maxMemoBytes: this.maxMemoBytes,
        maxControlReceipts: this.maxControlReceipts, controlReceiptTtlMs: this.controlReceiptTtlMs,
        epochFactory: this.epochFactory, now: this.now, setTimer: this.setTimer, clearTimer: this.clearTimer,
        log: this.log});
      lane.identities = this.identities;
      lane.project = this.project;
      if (this.backends.has(account)) {
        lane.backends.set(account, this.backends.get(account)); this.backends.delete(account);
      }
      this.lanes.set(account, lane);
    }
    return this.lanes.get(account);
  }

  status() {
    const lease = this.lease;
    return {accounts: ['A', 'B'], human_account: lease?.takeover?.account ?? null, human_ticket: lease?.takeover?.ticket ?? null, project_id: this.project, session_id: this.sessionIds.A, run_id: lease?.run_id ?? null,
      attempt: lease?.attempt ?? null, epoch: lease?.epoch ?? null,
      human: lease?.mode === 'human', control: lease?.mode ?? 'idle',
      human_expires_at: lease?.takeover?.expiresAt ?? null,
      release_pending: !!lease?.revoking, uncertain: !!lease?.uncertain, closed: this.closing};
  }

  async dispatch(input) {
    try {
      const c = validateCommand(input);
      if (this.closing && !['status', 'release', 'close', 'identity_release'].includes(c.operation)) throw new BrowserServiceError('service_closed');
      if (this.project && this.project !== c.project_id) throw new BrowserServiceError('project_mismatch');
      const laneKey = `${c.run_id}:${c.attempt}`;
      const laneAccount = this.laneRuns.get(laneKey);
      if ((c.operation === 'prepare' && c.arguments.independent === true) || laneAccount) {
        const account = laneAccount ?? c.arguments.account;
        if (!['A', 'B'].includes(account) || (c.arguments.account && c.arguments.account !== account)) throw new BrowserServiceError('invalid_request');
        if (this.lease) throw new BrowserServiceError('browser_busy'); // legacy Runs hold both pages
        this.project ??= c.project_id;
        // Routing lives only while the Run can still hold its lane; replay protection
        // is the lane's retired/attempt fence and the identity retired markers.
        this.laneRuns.set(laneKey, account);
        const lane = this.lane(account);
        const response = await lane.dispatch({...c, arguments: {...c.arguments, ...(c.operation === 'prepare' ? {independent: false} : {})}});
        if (this.laneRunSettled(lane, c, response)) this.laneRuns.delete(laneKey);
        return response;
      }
      if (c.operation === 'identity') {
        this.project ??= c.project_id;
        return success(await this.identities.dispatch(c));
      }
      if (c.operation === 'identity_inject') {
        // Trusted gateway lookup relayed by the Dispatcher; it holds no lease.
        return success(await this.identities.inject(c.project_id, c.arguments));
      }
      if (c.operation === 'identity_release') {
        await this.identities.release(c.run_id, c.attempt);
        return success({released: true});
      }
      if (c.request_id && ['prepare', 'handback'].includes(c.operation)) {
        this.pruneControlReceipts();
        const prior = this.controlReceipts.get(controlKey(c));
        if (prior) {
          if (prior.hash !== controlFingerprint(c)) throw new BrowserServiceError('request_conflict');
          return await this.controlResponse(c, prior);
        }
        if (c.operation === 'prepare' || this.lease?.standalone) {
          if (c.operation === 'prepare') this.validatePreparation(c);
          else {
            const lease = this.authorize(c);
            if (!this.humanAuthorized(lease, c)) throw new BrowserServiceError('human_control');
          }
          // Admission reserves the receipt needed to finish this preparation.
          const requiredSlots = c.operation === 'prepare' ? 2 : 1;
          if (this.controlReceipts.size + requiredSlots > this.maxControlReceipts) throw new BrowserServiceError('request_limit');
          const receipt = {hash: controlFingerprint(c), completedAt: null, promise: null,
            leaseKey: key(c), leaseEpoch: c.epoch ?? null};
          this.controlReceipts.set(controlKey(c), receipt);
          receipt.promise = this.execute(c).catch(publicFailure).then(response => {
            if (this.lease?.standalone && key(this.lease) === receipt.leaseKey) receipt.leaseEpoch = this.lease.epoch;
            // Unknown response deadlines never expire still-running control work.
            this.retainControlUntilDrain(receipt);
            return response;
          });
          return await this.controlResponse(c, receipt);
        }
      }
      return await this.execute(c);
    } catch (error) { return publicFailure(error); }
  }

  // True once the lane no longer holds this Run: release/close was confirmed, or an
  // identity_release left no lease behind. A failed release keeps the route for retry.
  laneRunSettled(lane, c, response) {
    if (c.operation === 'release' || c.operation === 'close') return response.ok === true;
    if (c.operation === 'identity_release') return response.ok === true && !(lane.lease && key(lane.lease) === key(c));
    return false;
  }

  pruneControlReceipts() {
    const now = this.now();
    for (const [id, receipt] of this.controlReceipts) {
      const lease = this.lease;
      const releaseUnconfirmed = lease?.standalone && (lease.revoking || lease.uncertain)
        && key(lease) === receipt.leaseKey && lease.epoch === receipt.leaseEpoch;
      if (!releaseUnconfirmed && receipt.completedAt !== null && now - receipt.completedAt >= this.controlReceiptTtlMs) this.controlReceipts.delete(id);
    }
  }

  retainControlUntilDrain(receipt) {
    receipt.completedAt = null;
    const drained = () => { receipt.completedAt = this.now(); };
    this.tail.then(drained, drained);
  }

  async controlResponse(c, receipt) {
    const response = await receipt.promise;
    if (c.operation === 'prepare') {
      const lease = this.lease;
      if (response.ok) {
        if (!lease || key(lease) !== key(c) || lease.epoch !== response.result.epoch
            || lease.mode !== 'human' || lease.revoking || lease.uncertain
            || lease.takeover?.ticket !== c.request_id || lease.takeover.account !== c.arguments.account
            || lease.takeover.expiresAt <= this.now() / 1000) return failure('stale_epoch');
      } else if (response.error?.code === 'result_unknown') {
        if (!lease || key(lease) !== key(c)) return failure('stale_epoch');
        // Retry only settled control-drain failures for this exact preparation.
        // The original takeover and every browser action remain unreplayed.
        if (lease.standalone && lease.revoking && !lease.releaseWork) {
          void this.release(lease);
          this.retainControlUntilDrain(receipt);
        }
      }
    }
    return response;
  }

  async execute(c) {
    if (['claim', 'prepare'].includes(c.operation) && this.lease?.standalone
        && (this.lease.revoking || this.lease.uncertain)) {
      const released = await this.release(this.lease);
      if (!released.ok) throw new BrowserServiceError('operator_preparing');
    }
    if (c.operation === 'prepare') return await this.prepare(c);
    if (c.operation === 'claim') return success(this.claim(c));
    if (!this.project) {
      if (c.operation === 'status') return success(this.status());
      if (!['release', 'close'].includes(c.operation)) throw new BrowserServiceError('not_holder');
      // A cancellation may arrive before its claim. Bind and tombstone it,
      // rather than acknowledging a release that a late claim can undo.
      this.project = c.project_id;
    }
    if (c.operation === 'status') return success(this.status());
    if (c.operation === 'release') return await this.release(c);
    if (c.operation === 'close') return await this.close();
    if (this.closing) throw new BrowserServiceError('service_closed');
    const lease = this.authorize(c);
    if (lease.takeover && this.now() / 1000 >= lease.takeover.expiresAt) this.expireHuman(lease, lease.takeover);
    if (!c.request_id && !(c.operation === 'human' && c.arguments.action === 'screenshot')) throw new BrowserServiceError('invalid_request');
    const {account = 'A', ticket} = c.arguments;
    if (!['A', 'B'].includes(account)) throw new BrowserServiceError('invalid_request');
    const readOnly = c.operation === 'human' && c.arguments.action === 'screenshot';
    if (readOnly) {
      if (!this.humanAuthorized(lease, c) || lease.revoking) throw new BrowserServiceError('human_control');
      if (lease.uncertain) throw new BrowserServiceError('result_unknown');
      return await this.screenshot(lease, c);
    }
    const hash = fingerprint(c);
    const prior = lease.requests.get(c.request_id) ?? lease.handbacks.get(c.request_id);
    if (prior) {
      if (prior.hash !== hash) throw new BrowserServiceError('request_conflict');
      return await prior.promise;
    }
    if (lease.revoking) throw new BrowserServiceError('release_pending');
    if (c.operation === 'call') {
      if (!SHARED_TOOLS.includes(c.arguments.tool) || !isRecord(c.arguments.arguments)
          || Object.keys(c.arguments).some(k => !['tool', 'arguments', 'account'].includes(k))) throw new BrowserServiceError('invalid_request');
      const args = c.arguments.arguments;
      if (args.private_fill && Object.keys(args).length !== 1) throw new BrowserServiceError('invalid_request');
      if (c.arguments.tool === 'browser' && Object.hasOwn(args, 'observe')) {
        if (args.observe !== true || Object.keys(args).length !== 1) throw new BrowserServiceError('invalid_request');
        // A concurrent/failed control transfer is fenced until trusted release.
        // A probe cannot reclaim its ticket or restore AI control.
        if (lease.uncertain && !lease.failedAccounts) throw new BrowserServiceError('service_release_required');
        if (lease.mode !== 'ai') throw new BrowserServiceError('human_control');
        return await this.observe(lease, c);
      }
      if (c.arguments.tool === 'browser' && !args.private_fill && (typeof args.code !== 'string' || !args.code.trim())) throw new BrowserServiceError('invalid_request');
    }
    if (lease.uncertain) throw new BrowserServiceError(lease.failedAccounts ? 'service_observation_required' : 'result_unknown');
    const handback = c.operation === 'handback';
    if (!handback && (lease.requests.size >= this.maxRequests || lease.memoBytes >= this.maxMemoBytes || lease.pending >= 8)) throw new BrowserServiceError('request_limit');
    if (c.operation === 'call') {
      if (lease.mode !== 'ai') throw new BrowserServiceError('human_control');
    } else if (c.operation === 'takeover') {
      if (lease.mode !== 'ai') throw new BrowserServiceError('human_control');
      if ((account === 'B' || ticket !== undefined) && ticket !== c.request_id) throw new BrowserServiceError('invalid_request');
      if (lease.handbacks.size >= this.maxControlReceipts) throw new BrowserServiceError('request_limit');
      this.startTakeover(lease, c.arguments.expires_at, account, ticket);
    } else if (c.operation === 'handback') {
      if (!this.humanAuthorized(lease, c)) throw new BrowserServiceError('human_control');
      this.clearTakeover(lease);
      lease.mode = 'handing_back';
    } else if (c.operation === 'human' && !this.humanAuthorized(lease, c)) {
      throw new BrowserServiceError('human_control');
    }
    lease.pending++;
    const promise = this.schedule(lease, c).then(response => {
      if (!response.ok && lease.standalone && lease.uncertain) void this.release(lease);
      if (!handback) lease.memoBytes += jsonBytes(response);
      return response;
    }).finally(() => { lease.pending--; });
    (handback ? lease.handbacks : lease.requests).set(c.request_id, {hash, promise});
    return await promise;
  }

  async observe(lease, c) {
    // This fixed read has no mutation receipt. Bound polling even when the
    // request ledger is full or the prior action/close outlives its response.
    const account = c.arguments.account ?? 'A';
    if (!lease.observations.has(account)) {
      const flight = this.schedule(lease, c, () => lease.observations.delete(account), true);
      lease.observations.set(account, flight);
    }
    const response = await lease.observations.get(account);
    // Recheck every waiter after an in-flight observation, just as for human
    // screenshots. Takeover/release can fence the view before its SDK reply.
    if (this.closing || this.lease !== lease || lease.revoking) return failure('release_pending');
    if (lease.uncertain && !lease.failedAccounts) return failure('service_release_required');
    if (lease.mode !== 'ai') return failure('human_control');
    return response;
  }

  humanAuthorized(lease, c) {
    return lease.mode === 'human' && lease.takeover?.account === (c.arguments.account ?? 'A')
      && lease.takeover.ticket === c.arguments.ticket;
  }

  async screenshot(lease, c) {
    const takeover = lease.takeover;
    const account = c.arguments.account ?? 'A';
    let flight = lease.screenshot;
    if (!flight || flight.takeover !== takeover || flight.account !== account) {
      flight = {takeover, account, promise: null};
      lease.screenshot = flight;
      const current = flight;
      flight.promise = this.schedule(lease, c, () => {
        // A response deadline does not cancel the underlying SDK operation.
        if (lease.screenshot === current) lease.screenshot = null;
      });
    }
    const response = await flight.promise;
    // Handback/expiry can fence a frame while its screenshot is in flight.
    if (this.closing || this.lease !== lease || lease.revoking) return failure('release_pending');
    if (lease.takeover !== takeover || !this.humanAuthorized(lease, c)) return failure('human_control');
    return response;
  }

  // Preparation holds a bounded lease until handback; it never preempts a Run.
  validatePreparation(c) {
    if (!c.request_id || c.arguments.ticket !== c.request_id || !['A', 'B'].includes(c.arguments.account))
      throw new BrowserServiceError('invalid_request');
    const expiry = c.arguments.expires_at, now = this.now() / 1000;
    if (expiry !== undefined && (typeof expiry !== 'number' || !Number.isFinite(expiry) || expiry > now + 1800)) throw new BrowserServiceError('invalid_request');
    if ((expiry !== undefined && expiry <= now)
        || (c.attempt <= (this.attempts.get(c.run_id) || 0) && (!this.lease || key(this.lease) !== key(c)))) throw new BrowserServiceError('stale_epoch');
    if (this.lease && !this.lease.standalone) throw new BrowserServiceError('browser_busy');
    if (this.lease && !this.lease.revoking && !this.lease.uncertain) {
      if (key(this.lease) !== key(c)) throw new BrowserServiceError('operator_preparing');
      if (this.lease.takeover?.ticket !== c.request_id || this.lease.takeover.account !== c.arguments.account) throw new BrowserServiceError('human_control');
    }
  }

  async prepare(c) {
    this.validatePreparation(c);
    const standalone = !this.lease;
    if (standalone) {
      this.claim(c);
      this.lease.standalone = true;
    }
    const lease = this.lease;
    const result = await this.dispatch({...c, operation: 'takeover', run_id: lease.run_id, attempt: lease.attempt, epoch: lease.epoch});
    if (!result.ok && standalone && !(await this.release(lease)).ok) return failure('result_unknown');
    return result;
  }

  claim(c) {
    if ([...this.lanes.values()].some(lane => lane.lease)) throw new BrowserServiceError('operator_preparing');
    if (this.closing) throw new BrowserServiceError('service_closed');
    if (this.retired.has(key(c))) throw new BrowserServiceError('stale_epoch');
    if (this.lease) {
      if (key(this.lease) !== key(c)) throw new BrowserServiceError(this.lease.standalone ? 'operator_preparing' : 'browser_busy');
      if (this.lease.revoking) throw new BrowserServiceError('release_pending');
      if (this.lease.uncertain) throw new BrowserServiceError('result_unknown');
      return this.status();
    }
    if (c.attempt <= (this.attempts.get(c.run_id) || 0)) throw new BrowserServiceError('stale_epoch');
    this.project = c.project_id;
    this.attempts.set(c.run_id, c.attempt);
    this.lease = {run_id: c.run_id, attempt: c.attempt, epoch: this.epochFactory(), mode: 'ai', revoking: false, uncertain: false,
      initialSessionIds: {...this.sessionIds}, observations: new Map(), requests: new Map(), handbacks: new Map(), memoBytes: 0, pending: 0};
    return this.status();
  }

  authorize(c) {
    if (!this.lease || key(this.lease) !== key(c)) throw new BrowserServiceError('not_holder');
    if (!c.epoch || c.epoch !== this.lease.epoch) throw new BrowserServiceError('stale_epoch');
    return this.lease;
  }

  clearTakeover(lease) {
    if (lease?.takeover) this.clearTimer(lease.takeover.timer);
    if (lease) lease.takeover = null;
  }

  startTakeover(lease, suppliedExpiry, account, ticketId) {
    const now = this.now() / 1000;
    const expiresAt = suppliedExpiry ?? now + 1800;
    if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > now + 1800) {
      throw new BrowserServiceError('invalid_request');
    }
    this.clearTakeover(lease);
    // Both the lease and this ticket must still be current when a timer fires.
    const ticket = {expiresAt, account, ticket: ticketId, timer: null};
    lease.takeover = ticket;
    lease.mode = 'taking_over'; // fence queued/new AI calls immediately
    ticket.timer = this.setTimer(() => this.expireHuman(lease, ticket), Math.max(1, (expiresAt - now) * 1000));
    ticket.timer?.unref?.();
  }

  expireHuman(lease, ticket) {
    if (this.lease !== lease || lease.takeover !== ticket || lease.revoking || this.closing
        || !['taking_over', 'human'].includes(lease.mode)) return;
    if (lease.standalone) {
      void this.release(lease);
      return;
    }
    this.clearTakeover(lease);
    lease.mode = 'handing_back'; // fence human input before waiting for in-flight work
    const work = this.tail.then(async () => {
      if (this.lease !== lease || lease.revoking || this.closing || lease.mode !== 'handing_back') return;
      if (this.backends.has(ticket.account)) await (await this.backends.get(ticket.account)).handback?.();
      if (this.lease === lease && !lease.revoking && !this.closing) lease.mode = 'ai';
    });
    this.tail = work.then(() => {}, () => { lease.uncertain = true; });
  }

  backend(account) {
    if (this.lanes.has(account)) return this.lanes.get(account).backend(account);
    if (!this.backends.has(account)) {
      const session_id = this.sessionIds[account];
      const backend = Promise.resolve().then(() => this.backendFactory({project_id: this.project, account, session_id})).catch(error => {
        this.backends.delete(account);
        throw error;
      });
      this.backends.set(account, backend);
    }
    return this.backends.get(account);
  }

  diagnostic(phase, c, details) {
    try {
      this.log({event: 'browser_service_action', phase, project_id: c.project_id, run_id: c.run_id,
        attempt: c.attempt, epoch: c.epoch, operation: c.operation, request_id: c.request_id ?? null,
        account: c.arguments.account ?? 'A',
        action: c.operation === 'human' && humanActions.has(c.arguments.action) ? c.arguments.action : null,
        ...details});
    } catch { /* Diagnostics must not change browser control or action results. */ }
  }

  fence(lease, c, resetBackend = true) {
    lease.uncertain = true;
    if (c.operation === 'call' && lease.mode === 'ai' && !lease.standalone) {
      lease.failedAccounts ??= new Set();
      if (resetBackend) lease.failedAccounts.add(c.arguments.account ?? 'A');
    }
  }

  async resetFailedAccounts(lease) {
    // Unknown human/control effects retain the existing full release fence.
    const failed = lease.failedAccounts ?? new Set(['A', 'B']);
    for (const account of failed) {
      const holder = this.lanes.get(account) ?? this;
      const backend = holder.backends.get(account);
      if (backend) await (await backend).close();
      // A failed or hanging close keeps both the old identity and backend.
      holder.backends.delete(account);
      holder.sessionIds[account] = this.sessionIds[account] = sessionId(account);
      failed.delete(account);
    }
  }

  async perform(lease, c, backend, observe, remainingMs) {
    if (observe) {
      const account = c.arguments.account ?? 'A';
      const page = await backend.observe(remainingMs);
      return {...page, session_replaced: this.sessionIds[account] !== lease.initialSessionIds[account]};
    }
    if (c.operation === 'call') return backend.call(c.arguments.tool, c.arguments.arguments, c.request_id, remainingMs);
    if (c.operation === 'human') {
      const {account, ticket, ...input} = c.arguments;
      if (input.action === 'publish_identity') return this.identities.publish(c.project_id, account ?? 'A', JSON.parse(input.text), backend);
      return backend.human(input);
    }
    if (c.operation === 'takeover') {
      await backend.takeover?.(c.arguments.entry_url);
      if (lease.revoking || lease.mode !== 'taking_over') throw new BrowserServiceError('human_control');
      lease.mode = 'human';
    } else if (c.operation === 'handback') {
      await backend.handback?.();
      if (!lease.revoking) {
        lease.mode = 'ai';
        if (lease.standalone) this.lease = null;
      }
    } else throw new BrowserServiceError('unsupported_operation');
    return this.status();
  }

  schedule(lease, c, onSettled, observe = false) {
    const poll = c.operation === 'human' && c.arguments.action === 'screenshot';
    const timeoutCode = poll ? 'frame_unavailable' : c.operation === 'call' ? 'service_action_timeout' : 'result_unknown';
    let started = false, settled = false, overran = false;
    const account = c.arguments.account ?? 'A';
    const queuedAt = this.now();
    const remaining = () => this.actionTimeoutMs - (this.now() - queuedAt);
    let stage = 'queued';
    const timing = () => ({stage, execution: started ? 'started' : 'queued', elapsed_ms: Math.max(0, this.now() - queuedAt)});
    // Frame polls run every ~1.5 s: log a screenshot only once it fails or overruns.
    if (!poll) this.diagnostic('queued', c, {});
    const work = this.tail.then(async () => {
      if (this.closing || this.lease !== lease || lease.revoking) throw new BrowserServiceError('release_pending');
      if (overran || remaining() <= 0) throw new BrowserServiceError(observe ? 'service_recovery_pending' : timeoutCode);
      // An earlier action can fail while a read is queued. Decide whether
      // this fixed probe needs recovery only once it owns the queue.
      if (lease.uncertain) {
        if (!observe) throw new BrowserServiceError(lease.failedAccounts ? 'service_observation_required' : 'result_unknown');
        if (!lease.failedAccounts) throw new BrowserServiceError('service_release_required');
      }
      if (c.operation === 'call' && lease.mode !== 'ai') throw new BrowserServiceError('human_control');
      if (c.operation === 'human' && !this.humanAuthorized(lease, c)) throw new BrowserServiceError('human_control');
      if (c.operation === 'takeover' && lease.mode !== 'taking_over') throw new BrowserServiceError('human_control');
      started = true;
      if (!poll) this.diagnostic('started', c, {queued_ms: Math.max(0, this.now() - queuedAt)});
      if (observe && lease.uncertain) {
        stage = 'account_recovery';
        // tail has drained every action admitted before this independent read.
        // Only invalidated accounts lose their page and start a new session.
        try { await this.resetFailedAccounts(lease); }
        catch { throw new BrowserServiceError('service_recovery_pending'); }
        if (this.closing || this.lease !== lease || lease.revoking) throw new BrowserServiceError('release_pending');
        if (overran || remaining() <= 0) throw new BrowserServiceError('service_recovery_pending');
      }
      stage = 'backend';
      let backend;
      try { backend = await this.backend(account); }
      catch (error) { this.fence(lease, c); throw error; }
      if (overran || remaining() <= 0) {
        if (!poll) this.fence(lease, c);
        throw new BrowserServiceError(timeoutCode);
      }
      let result;
      try {
        stage = observe ? 'observe' : c.operation;
        result = await this.perform(lease, c, backend, observe, remaining());
      } catch (error) {
        if (!(error instanceof BrowserServiceError) || unknownCallErrors.has(error.code) || (c.operation === 'call' && error.code === 'backend_unavailable')) {
          this.fence(lease, c);
          // Human/preparation receipts keep their existing public contract.
          if (c.operation !== 'call') throw new BrowserServiceError('result_unknown');
        }
        throw error;
      }
      stage = 'receipt';
      const nativeCall = c.operation === 'call' && !observe;
      try {
        const json = JSON.stringify(result);
        if (Buffer.byteLength(json) > MAX_RESPONSE_BYTES - 256) throw new BrowserServiceError('message_too_large');
        // Memoize the exact JSON that passed the bound; later transport and
        // duplicate requests must not re-read a mutable native tool result.
        return success(nativeCall ? JSON.parse(json) : result);
      } catch (error) {
        if (nativeCall) {
          // The SDK returned and may have changed the page. Preserve that page
          // for inspection, fence mutations and memoize the undeliverable receipt.
          this.fence(lease, c, false);
          throw new BrowserServiceError('action_receipt_unavailable');
        }
        throw error instanceof BrowserServiceError ? error : new BrowserServiceError('backend_unavailable');
      }
    });
    const finish = error => {
      settled = true;
      if (!poll || error || overran) {
        const details = {code: error ? publicFailure(error).error.code : null, ...timing()};
        if (error instanceof BrowserServiceError && sdkPhases.has(error.sdk_phase)) {
          details.sdk_phase = error.sdk_phase;
          if (Number.isSafeInteger(error.sdk_timeout_ms) && error.sdk_timeout_ms > 0 && error.sdk_timeout_ms <= CALL_TIMEOUT_MS) {
            details.sdk_timeout_ms = error.sdk_timeout_ms;
          }
        }
        this.diagnostic('settled', c, details);
      }
      onSettled?.();
    };
    this.tail = work.then(() => finish(null), finish);
    return deadline(work, this.actionTimeoutMs, timeoutCode).catch(error => {
      if (!settled) {
        overran = true;
        if (observe && (!started || stage === 'account_recovery')) error = new BrowserServiceError('service_recovery_pending');
        else if (!poll && (started || c.operation !== 'call')) this.fence(lease, c);
        this.diagnostic('timeout', c, {code: publicFailure(error).error.code, ...timing()});
      }
      return publicFailure(error);
    });
  }

  retire(c) {
    this.retired.add(key(c));
    this.attempts.set(c.run_id, Math.max(c.attempt, this.attempts.get(c.run_id) || 0));
  }

  async release(c) {
    const lease = this.lease;
    // Late cancellation must fence a late claim, but never clear another Run's lease.
    if (!lease || key(lease) !== key(c)) {
      this.retire(c);
      return success({released: true});
    }
    if (c.epoch !== undefined && c.epoch !== lease.epoch) return failure('stale_epoch');
    this.retire(c);
    this.clearTakeover(lease);
    lease.revoking = true;
    if (!lease.releaseWork) {
      const work = this.tail.then(async () => {
        if (lease.uncertain) await this.resetFailedAccounts(lease);
        for (const pending of this.backends.values()) await (await pending).release?.();
        for (const lane of this.lanes.values()) for (const pending of lane.backends.values()) await (await pending).release?.();
        if (this.lease === lease) this.lease = null;
        return success({released: true});
      });
      lease.releaseWork = work;
      this.tail = work.then(() => {}, () => { lease.releaseWork = null; });
    }
    try { return await deadline(lease.releaseWork, this.drainTimeoutMs, 'release_pending'); }
    catch { return failure('release_pending'); }
  }

  async close() {
    this.closing = true;
    this.clearTakeover(this.lease);
    if (this.lease) this.lease.revoking = true;
    // A timed-out close is retryable control, never a false drain acknowledgement.
    if (!this.closePromise) this.closePromise = (async () => {
      await this.tail;
      if (this.identities.service === this) await this.identities.close();
      for (const lane of this.lanes.values()) {
        const receipt = await lane.close();
        if (receipt.ok !== true) throw new BrowserServiceError('release_pending');
      }
      for (const backend of this.backends.values()) await (await backend).close();
      this.lease = null;
      this.laneRuns.clear();
      return success({closed: true});
    })().catch(error => {
      // Only a settled failure permits another close attempt. A transport/drain
      // timeout must retain the still-running promise and cannot duplicate close.
      this.closePromise = null;
      throw error;
    });
    try { return await deadline(this.closePromise, this.drainTimeoutMs, 'release_pending'); }
    catch (error) { return publicFailure(error); }
  }
}
