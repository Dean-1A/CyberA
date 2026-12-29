// Test-only wrapper loaded by the REAL Pi extension loader.
// Production must additionally configure run/project/account ownership and locks.
import { createPiExtension } from '/opt/cyberagent-browser/node_modules/betterwright/dist/src/pi-extension.js';

export default createPiExtension({
  session: process.env.PROBE_SESSION || 'probe',
  autoScreenshot: false,
  closeBrowserOnShutdown: true,
  browserOptions: {
    home: process.env.PROBE_BROWSER_HOME || '/tmp/pi-betterwright-probe',
    profile: process.env.PROBE_PROFILE || 'account-a',
    provider: { executablePath: '/opt/ms-playwright/chromium-1187/chrome-linux/chrome' },
    chromiumArgs: ['--no-sandbox'], // only isolated --network none fixture tests
    adBlock: false,
    vault: false,
    credentialCapture: false,
    headless: true,
    downloadPolicy: 'deny',
  },
});
