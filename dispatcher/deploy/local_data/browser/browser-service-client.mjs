import net from 'node:net';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {CLIENT_TIMEOUT_MS, MAX_COMMAND_BYTES, MAX_RESPONSE_BYTES, SOCKET_PATH, BrowserServiceError, decodeJSON, failure, publicFailure, validateCommand} from './browser-service-protocol.mjs';

export async function readCommand(stream, {limit = MAX_COMMAND_BYTES, timeoutMs = 5000} = {}) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    const finish = (error, value) => {
      clearTimeout(timer);
      stream.removeListener('data', data);
      stream.removeListener('end', end);
      stream.removeListener('error', failed);
      if (error) { stream.pause(); reject(error); } else resolve(value);
    };
    const data = chunk => {
      chunk = Buffer.from(chunk);
      size += chunk.length;
      if (size > limit) { finish(new BrowserServiceError('message_too_large')); return; }
      chunks.push(chunk);
    };
    const end = () => {
      try { finish(null, validateCommand(decodeJSON(Buffer.concat(chunks), limit))); }
      catch (error) { finish(error); }
    };
    const failed = () => finish(new BrowserServiceError('invalid_request'));
    const timer = setTimeout(() => finish(new BrowserServiceError('timeout')), timeoutMs);
    stream.on('data', data).once('end', end).once('error', failed);
  });
}

export async function requestBrowserService(command, {socketPath = SOCKET_PATH, timeoutMs = CLIENT_TIMEOUT_MS, connect = net.createConnection} = {}) {
  try { validateCommand(command); }
  catch (error) { return publicFailure(error); }
  return new Promise(resolve => {
    let done = false;
    let size = 0;
    let chunks = [];
    const socket = connect({path: socketPath});
    const finish = value => {
      if (done) return;
      done = true;
      socket.destroy();
      chunks = [];
      resolve(value);
    };
    socket.setTimeout(timeoutMs, () => finish(failure('timeout')));
    socket.once('error', () => finish(failure('transport_error')));
    socket.once('connect', () => socket.end(JSON.stringify(command) + '\n'));
    socket.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_RESPONSE_BYTES) { finish(failure('message_too_large')); return; }
      chunks.push(chunk);
    });
    socket.once('end', () => {
      try {
        const response = decodeJSON(Buffer.concat(chunks), MAX_RESPONSE_BYTES);
        if (typeof response?.ok !== 'boolean' || (!response.ok && typeof response.error?.code !== 'string')) throw new Error('invalid');
        finish(response);
      } catch { finish(failure('transport_error')); }
    });
    socket.once('close', () => { if (!done) finish(failure('transport_error')); });
  });
}

export async function main() {
  let response;
  try { response = await requestBrowserService(await readCommand(process.stdin)); }
  catch (error) { response = publicFailure(error); }
  // Exactly one JSON response, including protocol errors. No browser code loads here.
  process.stdout.write(JSON.stringify(response) + '\n');
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch(() => { process.stdout.write(JSON.stringify(failure('transport_error')) + '\n'); process.exitCode = 1; });
}
