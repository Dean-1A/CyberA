// Actual installed Pi 1.4.0 session manager, no model/runtime creation or requests.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { SessionManager } from '/usr/local/lib/node_modules/@earendil-works/pi-coding-agent/dist/core/session-manager.js';
const pkg = JSON.parse(readFileSync('/usr/local/lib/node_modules/@earendil-works/pi-coding-agent/package.json', 'utf8'));
assert.equal(pkg.version, '1.4.0');
const [path, id, mode] = process.argv.slice(2);
const session = SessionManager.open(path);
assert.equal(session.getSessionId(), id);
assert.equal(session.getSessionFile(), path);
if (mode === 'before-stdout' || mode === 'append-silent') {
  session.appendMessage({role: 'user', content: 'persisted-before-first-stdout', timestamp: Date.now()});
  writeFileSync(path + '.opened', id);
  if (mode === 'before-stdout') await new Promise(resolve => setTimeout(resolve, 60000));
}
if (mode !== 'append-silent') console.log(JSON.stringify({id: session.getSessionId(), path: session.getSessionFile(), cwd: session.getCwd(), entries: session.getEntries().length}));
