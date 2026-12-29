// 测试真实 Dispatcher Pi 拦截器；仅替换扩展注册宿主，不调用模型或执行命令。
const fs = require("node:fs");
const Module = require("node:module");
const ts = require("../../../web/node_modules/typescript");
const path = require("node:path");
const provider = path.resolve(process.argv[2]);
const compiled = ts.transpileModule(fs.readFileSync(provider, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
const loaded = new Module(provider, module);
loaded.filename = provider;
loaded.paths = module.paths;
const originalRequire = loaded.require.bind(loaded);
loaded.require = (name) => name === "@earendil-works/pi-ai"
  ? Object.fromEntries(["openAIResponsesApi", "openAICompletionsApi", "anthropicMessagesApi"].map((name) => [name, () => ({
      streamSimple() { throw new Error("Approval-hook fixture must not call a model"); },
    })]))
  : originalRequire(name);
loaded._compile(compiled, provider);
const hooks = {};
loaded.exports.default({ registerProvider() {}, on(name, callback) { hooks[name] = callback; } });
hooks.tool_call({
  toolName: "bash", toolCallId: "hook-test", input: { command: "curl https://example.invalid/hook-test" },
}, { signal: new AbortController().signal }).then((result) => {
  console.log(JSON.stringify({ blocked: result?.block === true, reason: result?.reason || "" }));
}).catch((error) => { console.error(error); process.exitCode = 1; });
