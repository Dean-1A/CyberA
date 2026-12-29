import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export const digest = value => createHash('sha256').update(value).digest('hex');
export function runtimeIdentity(env = process.env) {
  const runId = env.AGENT_DISPATCHER_RUN_ID || '';
  const project = runId.split('/')[0];
  if (!/^proj_[a-f0-9]{32}$/.test(project)) throw new Error('Managed browser requires a dispatcher-owned project Run');
  const root = env.CYBER_AGENT_BROWSER_STATE_ROOT || '/home/kali/.cyberagent-browser';
  if (!path.isAbsolute(root)) throw new Error('Browser state root must be absolute');
  const chromiumArgs = env.CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX === 'disabled' ? ['--no-sandbox'] : [];
  // Chromium ignores proxy variables, and BetterWright rejects --proxy-server
  // (its local guard must see every connection). The guard instead chains to
  // the container's recording gateway, the HTTPS_PROXY the Dispatcher injects,
  // through BetterWright's upstreamProxy option. No other proxy source is read.
  const upstreamProxy = env.HTTPS_PROXY || env.https_proxy || undefined;
  const launchMode = env.CYBER_AGENT_BROWSER_LAUNCH_MODE || 'playwright';
  if (!['playwright', 'desktop'].includes(launchMode)) throw new Error('Unsupported browser launch mode');
  // Two modes only: playwright is headless, desktop is a headed native process.
  if (env.CYBER_AGENT_BROWSER_HEADLESS !== undefined) throw new Error('CYBER_AGENT_BROWSER_HEADLESS was removed; set CYBER_AGENT_BROWSER_LAUNCH_MODE=playwright|desktop');
  const locale = env.CYBER_AGENT_BROWSER_LOCALE || undefined;
  if (locale) Intl.getCanonicalLocales(locale);
  const timezoneId = env.CYBER_AGENT_BROWSER_TIMEZONE || undefined;
  if (timezoneId) new Intl.DateTimeFormat('en', {timeZone: timezoneId});
  return {runId, project, home: path.join(root, digest(project)), profile: 'project-default',
    executablePath: env.CYBER_AGENT_BROWSER_EXECUTABLE || '/opt/cyberagent-browser/chromium',
    chromiumArgs, upstreamProxy, headless: launchMode === 'playwright', locale, timezoneId, launchMode};
}

export async function acquireProfileLock(home, profile) {
  if (!/^[A-Za-z0-9_-]+$/.test(profile)) throw new Error('Unsafe profile name');
  await fs.mkdir(home, {recursive: true, mode: 0o700});
  const stat = await fs.lstat(home);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Unsafe browser home');
  await fs.chmod(home, 0o700);
  const file = path.join(home, `${profile}.lock`);
  const handle = await fs.open(file, 'a', 0o600);
  await handle.close();
  const child = spawn('flock', ['-n', file, 'sh', '-c', 'printf READY; cat >/dev/null'], {stdio: ['pipe', 'pipe', 'pipe']});
  await new Promise((resolve, reject) => {
    let ready = '';
    child.stdout.on('data', chunk => { ready += chunk.toString(); if (ready.includes('READY')) resolve(); });
    child.once('error', () => reject(new Error('Browser profile lock service unavailable')));
    child.once('exit', code => reject(new Error(`Browser identity busy or unavailable (${code}); retry later, do not request another login`)));
  });
  return async () => {
    if (child.exitCode !== null) return;
    const exited = new Promise(resolve => child.once('exit', resolve));
    child.stdin.end();
    await exited;
  };
}
