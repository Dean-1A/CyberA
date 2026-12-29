# Project identity sessions

New DAST Execute RunSpecs may freeze `execution.identity_sessions={site,accounts}`.
`site` is a canonical HTTP origin derived from the project entry URL; accounts
are `[]`, `["A"]`, or `["A","B"]` from the existing creation-time account mode.
Dispatcher validates the pinned browser service runtime, issues an attempt capability,
and injects the policy. The worker cannot expand it in a tool request. Old
RunSpecs omit the field, preserve their hash, and retain the legacy browser.

The existing login takeover page lets the Operator publish each account using
an explicit read-only JSON identity URL, JSON Pointer, and expected string ID.
Baseline verification and state export bind to the SDK's actual selected page,
including when same-URL tabs have different sessionStorage. A private one-use
host binding returns the raw Page handle; no Cookie or storage value crosses
that binding. The same handle is used for the entire capture, and a changed
active page discards it. Baseline fetch/body reads abort after ten seconds and
host reads have a fifteen-second deadline.

An optional localStorage/sessionStorage key identifies a Bearer token; the token
itself is never supplied in a UI form or copied into RunSpec/FGS. Publication
checks the live page identity, exports that account's full cookie attributes and
same-origin storage, and separately checks HTTP portability. A handback alone
never publishes an authenticated identity. Failed publication leaves the last
version in place; consumers always recheck identity before their request.
Only the Operator publishes an identity; agents cannot republish one. An
automatic re-login with a saved site password restores the browser Step's live
page but does not publish a new version. When an identity stops verifying, the
Operator logs the account in again and publishes; earlier versions then fail
closed with `identity_stale`.

Snapshots and head pointers live under the existing private project volume,
mode 0600, atomic rename, scoped by project/origin/account and UUID version.
References expose identity baseline/source and portability metadata. There is
no scan of mixed project traffic. Gateway traffic remains the original record;
this feature uses private browser snapshots, not inferred traffic ownership.
A new publication replaces the head for that account/site only. Old references
fail closed, including already-open authenticated experiments on their next call.
A browser service restart keeps snapshots but invalidates live experiment handles.
Pending opens reserve an experiment entry before navigation/verification. Failed
closure keeps that entry (and its capacity reservation) until Run cleanup confirms
release. This also applies to a live lease whose identity check or release fails.
Parent browser service shutdown checks each child closure receipt; failure or timeout returns
`release_pending`, retaining the child for drain/retry rather than acknowledging
that the browser is closed.

`browser_session` is available only on opted-in Execute workers:

- `list` returns references for configured accounts, never credential values.
- `gateway_grant` is the only way a non-browser request uses an identity. It
  requires explicit site/account/version of an http-portable identity, verifies the
  baseline (a credential-changing baseline fails with `identity_stale`; rotating
  state is never silently republished) and returns a 15-minute
  `X-CyberAgent-Identity` header value bound to this Run attempt and version.
  Command-line tools send it through the recording gateway, which adds the
  credentials for the exact site and masks echoed values; the Worker never sees
  them. The browser service never sends a request on the Agent's behalf: the former `http`
  action is gone and request-shaped arguments are refused. The Dispatcher admits
  Runs with published identities only when `gateway_identity_token` is set, so the
  Worker sees one path regardless of deployment.
- `open` restores copyable Cookie/localStorage/sessionStorage into a fresh managed
  profile and checks identity. `call` runs BetterWright code against the returned
  experiment. `close` drains and deletes that temporary profile. Failed/unknown
  calls fence further mutations; no action is replayed.
- `live_open` continues the selected account's Operator page under an exclusive
  account lease, until `close`. This supports nonportable state and live callbacks.
  The other account's independent Operator preparation remains available. Every
  live opening has a fresh internal lease ID, so the same Run can close and reopen
  an account while retired leases and request receipts still prevent replay.

New proactive Operator preparations use independent account lanes. Old project
browser leases conservatively retain both pages and their existing scheduler
slot. A Step that only uses HTTP, isolated experiments, or the new account live
lease can declare `requires_browser:false`; the managed entry enforces capacity
and account ownership. `requires_browser:true`/legacy NULL keeps the old shared
project browser reservation. Non-browser workers never claim that slot merely
because identity references are available.

The host adapter owns raw Playwright handles behind BetterWright `hostTarget`.
Chromium uses the guard proxy; the guard chains to Dispatcher-injected HTTPS_PROXY.
HTTP contexts use that same gateway. Model snippets remain in BetterWright's
restricted realm. Profiles are locked; raw handles and state are not tool output.

Limits: exact-origin reuse (additional SSO origins stay on the Operator profile),
string JSON identity leaves, no automatic token extraction from arbitrary JS or
traffic. IndexedDB and partitioned cookies are marked nonportable; device keys,
service workers, in-memory tokens and client certificates may also fail restored
identity and require `live_open`. HTTP jar changes are ephemeral; rotation requires
a new Operator publication. Up to four independent experiments per project browser service; this does
not impose a global multi-container browser limit. Request history is bounded per grant (Run attempt), not per browser service: at most 512
requests and 64 MiB of memoized responses each, then `request_limit` for that grant
only. Releasing a grant (`identity_release`) drops its receipts and memoized responses
from memory and from `identities/grants/<grant>/`, leaving only a small `retired-*`
marker that answers every later request with `not_holder`; markers (and receipts of
grants idle for the same period) older than seven days are swept lazily. Persistent
receipt sentinels still fence action replay across browser service restarts (the old response
becomes unknown). Private snapshots are retained
with the project volume until project cleanup. Multi-process publication beyond the
single locked browser service is unsupported.

## Offline verification

```
uv sync --package agent-dispatcher --offline --frozen --group dev
.venv/bin/python -m pytest tests/unit/runs/test_project_browser.py tests/unit/runs/test_project_browser_api.py ../packages/dispatcher-contracts/tests -q
node --test deploy/local_data/browser/identity-sessions.test.mjs deploy/local_data/browser/trusted-state.test.mjs deploy/local_data/browser/browser-service.test.mjs deploy/local_data/browser/browser-service-backend.test.mjs deploy/local_data/browser/browser-service-transport.test.mjs deploy/local_data/browser/shared-extension.test.mjs deploy/local_data/browser/session-extension.test.mjs
IMAGE=<existing-local-worker> BROWSER_NODE_MODULES=<betterwright-node_modules> tests/docker/identity_sessions.sh
IMAGE=<existing-local-worker> BROWSER_NODE_MODULES=<betterwright-node_modules> tests/docker/managed_browser_recovery.sh
```

The Docker fixtures use `--network=none`, disposable tmpfs, no project volumes,
synthetic loopback accounts, and the actual installed Chromium/BetterWright SDK.
No real project dispatch, resume, login or deployment is part of verification.
