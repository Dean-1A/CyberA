// Compatibility fixes for the pinned SDK's host-owned browser path. Fail the
// image build when the upstream implementation changes instead of guessing.
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const packageRoot = path.join(root, 'node_modules', 'betterwright');
const metadata = JSON.parse(await fs.readFile(path.join(packageRoot, 'package.json'), 'utf8'));
if (metadata.version !== '2.9.1') throw new Error('Recheck host-target compatibility patches for this BetterWright version');
const file = path.join(packageRoot, 'dist', 'src', 'worker.js');
let source = await fs.readFile(file, 'utf8');
for (const [before, after] of [
  // A host-owned CDP browser is local and uses this worker's guard. Real
  // remote providers still retain their own egress and must not be changed.
  ['if (!remoteCdp && !upstreamReady) {', 'if ((!remoteCdp || launchConfig.hostOwnedTarget) && !upstreamReady) {'],
  // The browser service restores per-tab sessionStorage before attaching. One context
  // remains mandatory, but restoring multiple blank tabs is valid.
  ['browser.contexts().length !== 1 || existing.pages().length !== 1', 'browser.contexts().length !== 1 || existing.pages().length < 1'],
  ['Host target must expose exactly one context and one page.', 'Host target must expose exactly one context and at least one page.'],
]) {
  if (source.includes(after)) continue;
  if (source.split(before).length !== 2) throw new Error('Pinned host-target patch no longer matches uniquely');
  source = source.replace(before, after);
}
await fs.writeFile(file, source);
