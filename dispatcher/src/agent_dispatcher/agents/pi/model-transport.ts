// Model requests only. Never change global fetch, dispatcher, or proxy env:
// business tools and the project browser retain their existing egress policy.
import { getPackageDir } from "@earendil-works/pi-coding-agent";
import { createRequire } from "node:module";
import { join } from "node:path";

let directDispatcher: unknown;

export function modelTransportFetch(
  baseFetch: typeof fetch = globalThis.fetch,
  policy = process.env.PI_MODEL_PROXY_POLICY ?? "inherit",
): typeof fetch {
  if (policy === "inherit") return baseFetch;
  if (policy !== "direct") throw new Error("invalid PI_MODEL_PROXY_POLICY");
  if (!directDispatcher) {
    // Runtime extensions live outside the npm package (/opt, not node_modules).
    // Resolve the pinned Pi runtime's own Undici via its public package root.
    const require = createRequire(join(getPackageDir(), "package.json"));
    const { Agent } = require("undici");
    directDispatcher = new Agent({ allowH2: false });
  }
  return (input, init) => baseFetch(input, {
    ...init,
    dispatcher: directDispatcher,
  } as RequestInit);
}
