import net from 'node:net';
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {BrowserService} from './browser-service-core.mjs';
import {acquireProfileLock} from './browser-identity.mjs';
import {MAX_COMMAND_BYTES, MAX_RESPONSE_BYTES, SOCKET_PATH, deadline, decodeJSON, failure, publicFailure} from './browser-service-protocol.mjs';

export async function serveBrowserService({service, socketPath = SOCKET_PATH, acquireLock = acquireProfileLock} = {}) {
  if (!path.isAbsolute(socketPath) || path.basename(socketPath) !== 'browser-service.sock') throw new Error('Invalid service socket path');
  const root = path.dirname(socketPath);
  await fs.mkdir(root, {recursive: true, mode: 0o700});
  const stat = await fs.lstat(root);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Unsafe service directory');
  await fs.chmod(root, 0o700);
  const resolvedRoot = await fs.realpath(root);
  const target = path.join(resolvedRoot, 'browser-service.sock');
  const unlock = await acquireLock(resolvedRoot, 'browser-service');
  let server;
  let socketIdentity;
  try {
    try {
      const old = await fs.lstat(target);
      if (!old.isSocket() || old.isSymbolicLink()) throw new Error('Unsafe existing service socket');
      // Exact private path verified above; the process lock proves no other browser service is running.
      await fs.unlink(target);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    server = net.createServer({allowHalfOpen: true}, socket => {
      let bytes = 0;
      let chunks = [];
      let responded = false;
      const respond = value => {
        if (responded) return;
        responded = true;
        let text = JSON.stringify(value);
        if (Buffer.byteLength(text) > MAX_RESPONSE_BYTES) text = JSON.stringify(failure('message_too_large'));
        socket.end(text + '\n', () => socket.destroy());
      };
      socket.setTimeout(5000, () => respond(failure('timeout')));
      socket.on('error', () => {}); // Never log request bodies, browser output or secrets.
      socket.on('data', chunk => {
        if (responded) return;
        bytes += chunk.length;
        if (bytes > MAX_COMMAND_BYTES) { chunks = []; respond(failure('message_too_large')); return; }
        chunks.push(chunk);
      });
      socket.on('end', async () => {
        if (responded) return;
        socket.setTimeout(0);
        let command;
        try { command = decodeJSON(Buffer.concat(chunks)); }
        catch (error) { respond(publicFailure(error)); return; }
        chunks = [];
        // Client disconnect does not cancel or replay an already accepted action.
        respond(await service.dispatch(command));
      });
    });
    server.maxConnections = 32;
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(target, () => { server.removeListener('error', reject); resolve(); });
    });
    server.on('error', () => console.error('browser_service_socket_error'));
    await fs.chmod(target, 0o600);
    socketIdentity = await fs.lstat(target);
  } catch (error) { if (server?.listening) server.close(); await unlock(); throw error; }
  return {
    socketPath: target,
    async close() {
      await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      try {
        const current = await fs.lstat(target);
        if (current.isSocket() && current.dev === socketIdentity.dev && current.ino === socketIdentity.ino) await fs.unlink(target);
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
      await unlock();
    },
  };
}

export function installShutdownHandlers(service, server, {signals = process, exit = code => process.exit(code), timeoutMs = 8000, log = message => console.error(message)} = {}) {
  let stopping;
  const shutdown = () => {
    if (stopping) return stopping;
    stopping = (async () => {
      try {
        await deadline((async () => {
          const result = await service.close(); // fences synchronously before draining
          if (!result.ok) throw new Error('not_drained');
          await server.close();
        })(), timeoutMs, 'release_pending');
        exit(0);
      } catch { log('browser_service_shutdown_incomplete'); exit(1); }
    })();
    return stopping;
  };
  signals.once('SIGTERM', shutdown);
  signals.once('SIGINT', shutdown);
  return shutdown;
}

export async function main() {
  process.umask(0o077);
  // The browser service never writes protocol or browser diagnostics to stdout.
  console.log = (...args) => console.error(...args);
  console.info = (...args) => console.error(...args);
  const service = new BrowserService({backendFactory: async identity => {
    const {createBetterWrightBackend} = await import('./browser-service-backend.mjs');
    return createBetterWrightBackend(identity);
  }});
  const server = await serveBrowserService({service});
  console.error('browser_service_ready');
  installShutdownHandlers(service, server);
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch(() => { console.error('browser_service_start_failed'); process.exitCode = 1; });
}
