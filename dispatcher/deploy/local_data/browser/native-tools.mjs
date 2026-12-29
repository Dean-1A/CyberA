import {SHARED_TOOLS} from './browser-service-protocol.mjs';

// Capture the pinned native tool definitions without running any tool or hook.
// Shared-mode Pi uses only metadata; only the browser service executes definitions.
export function nativeTools(createPiExtension, options = {}) {
  const tools = new Map();
  const handlers = new Map();
  createPiExtension(options)({
    registerTool(tool) { if (SHARED_TOOLS.includes(tool.name)) tools.set(tool.name, tool); },
    on(name, handler) { handlers.set(name, handler); },
    registerCommand() {},
  });
  for (const name of SHARED_TOOLS) if (!tools.has(name)) throw new Error('Pinned browser tool definitions are incomplete');
  return {tools, handlers};
}
