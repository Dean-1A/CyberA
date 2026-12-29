// Run inside the recorded DAST Worker with --network none and --entrypoint node.
// Only the loopback proxy receives HTTP requests. Pi loads its installed extension.
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { configureHttpDispatcher } from "/usr/local/lib/node_modules/@earendil-works/pi-coding-agent/dist/core/http-dispatcher.js";
import { createExtensionRuntime, loadExtensions } from "/usr/local/lib/node_modules/@earendil-works/pi-coding-agent/dist/core/extensions/loader.js";

const records = new Map([
  ["public.example", ["198.19.0.17"]],
  ["other.example", ["198.18.0.22"]],
  ["private.example", ["172.20.1.34"]],
  ["mixed.example", ["198.18.0.1", "172.20.1.23"]],
]);
const originalLookup = dns.lookup;
dns.lookup = (host, options) => {
  const addresses = records.get(host);
  if (!addresses) return originalLookup(host, options);
  assert.equal(options.all, true);
  return Promise.resolve(addresses.map(address => ({ address, family: 4 })));
};
syncBuiltinESMExports();

const requests = [];
const redirects = {
  "/relative": "/payload",
  "/cross-origin": "http://other.example/payload",
  "/private": "http://private.example/denied",
};
const proof = "Response from the isolated fetch_content fixture.";
function serve(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  requests.push(url.href);
  const to = redirects[url.pathname];
  if (to) res.writeHead(302, { Location: to }).end();
  else res.writeHead(200, { "Content-Type": "text/plain", Connection: "close" }).end(proof);
}

// Pi's Undici dispatcher may use HTTP CONNECT even for HTTP origins.
const proxy = http.createServer(serve);
const tunnel = http.createServer(serve);
proxy.on("connect", (_req, socket, head) => {
  socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
  if (head.length) socket.unshift(head);
  tunnel.emit("connection", socket);
});
proxy.listen(0, "127.0.0.1");
await once(proxy, "listening");
const cache = mkdtempSync(join(tmpdir(), "pi-fetch-probe-"));
try {
  const proxyUrl = `http://127.0.0.1:${proxy.address().port}`;
  const proxyVars = ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"];
  for (const name of proxyVars) process.env[name] = proxyUrl;
  process.env.NO_PROXY = process.env.no_proxy = "localhost,127.0.0.1";
  process.env.NODE_USE_ENV_PROXY = "1";
  process.env.PI_CODING_AGENT_DIR = "/home/kali/.pi/agent";
  process.env.PI_WEB_ACCESS_CACHE_ROOT = cache;
  configureHttpDispatcher();
  const runtime = createExtensionRuntime();
  runtime.appendEntry = () => {};
  const entry = join(process.env.PI_CODING_AGENT_DIR, "npm/node_modules/pi-web-access/dist/index.js");
  const { extensions, errors } = await loadExtensions([entry], cache, undefined, runtime);
  assert.deepEqual(errors, []);
  const { definition } = extensions[0].tools.get("fetch_content");
  const cases = [
    ["public.example/payload", ["public.example/payload"], proof],
    ["public.example/default", ["public.example/default"], proof, "default"],
    ["public.example/relative", ["public.example/relative", "public.example/payload"], proof],
    ["public.example/cross-origin", ["public.example/cross-origin", "other.example/payload"], proof],
    ["public.example/private", ["public.example/private"], /Blocked internal address for private\.example/],
    ["private.example", [], /Blocked internal address/],
    ["mixed.example", [], /Blocked internal address.*172\.20\.1\.23/],
    ["198.19.0.29/payload", ["198.19.0.29/payload"], proof],
    ["127.0.0.1", [], /Blocked internal address/],
    ["169.254.169.254", [], /Blocked internal address/],
  ];
  for (const [target, expectedRequests, expectedText, mode = "raw"] of cases) {
    requests.length = 0;
    const args = { url: `http://${target}` };
    if (mode !== "default") args.mode = mode;
    const result = await definition.execute("smoke", args,
      AbortSignal.timeout(8000), undefined, { cwd: cache, hasUI: false });
    const text = result.content.map(part => part.text).join(" ");
    if (typeof expectedText === "string") assert.ok(text.includes(expectedText), `${target}: ${text}`);
    else assert.match(text, expectedText, target);
    assert.deepEqual(requests, expectedRequests.map(hostPath => `http://${hostPath}`), target);
  }
  console.log(`Passed ${cases.length} fetch_content cases through the installed Pi tool.`);
} finally {
  proxy.close();
  proxy.closeAllConnections();
  tunnel.closeAllConnections();
  rmSync(cache, { recursive: true, force: true });
}
