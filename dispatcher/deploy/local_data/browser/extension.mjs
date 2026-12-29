import {registerIdentitySessions} from './session-extension.mjs';
// Runs are HTTP clients of the browser service; there is no per-Run browser.
import {registerSharedBrowser} from './shared-extension.mjs';
export {runtimeIdentity, acquireProfileLock} from './browser-identity.mjs';

export function makeManagedBrowser({env = process.env, shared = registerSharedBrowser} = {}) {
  return async function managedBrowser(pi) {
    const access = env.AGENT_DISPATCHER_BROWSER_ACCESS;
    if (env.AGENT_DISPATCHER_IDENTITY_SESSIONS && env.AGENT_DISPATCHER_GRAPH_ONLY !== '1'
        && (env.AGENT_DISPATCHER_RUN_ID || '').split('/')[2] === 'execute') await registerIdentitySessions(pi, {env});
    if (!access || access === 'none' || env.AGENT_DISPATCHER_GRAPH_ONLY === '1') return;
    if ((env.AGENT_DISPATCHER_RUN_ID || '').split('/')[2] !== 'execute') return;
    if (access === 'project') return shared(pi, {env});
    throw new Error('Unsupported managed browser access policy');
  };
}
export default makeManagedBrowser();
