// Real Pi 1.4 + loopback scripted model: wire/tool validation, not model-choice proof.
// Run in the Worker with --network none; mount dispatcher and canonical skills at /workspace/.
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";

const dispatcher = resolve(process.env.SMOKE_DISPATCHER ?? "/workspace/dispatcher");
const skills = resolve(process.env.SMOKE_SKILLS ?? "/workspace/skills");
const piRoot = resolve(process.env.SMOKE_PI_ROOT ?? "/usr/local/lib/node_modules/@earendil-works/pi-coding-agent");
assert.equal(JSON.parse(readFileSync(join(piRoot, "package.json"), "utf8")).version, "1.4.0");
const directory = mkdtempSync(join(tmpdir(), "pi-dast-capabilities-"));
const toolExtension = join(directory, "tools.ts");
writeFileSync(toolExtension, `
import { createReadTool, createBashTool } from ${JSON.stringify(join(piRoot, "dist/index.js"))};
export default function (pi) {
  pi.registerTool(createReadTool(process.cwd()));
  if (process.env.SMOKE_BASH === "1") pi.registerTool(createBashTool(process.cwd()));
}
`);
const skillNames = ["dast-recon-scanner-cli", "dast-recon-artifact-reverse"];
const descriptions = skillNames.map(name => {
  const manifest = readFileSync(join(skills, name, "SKILL.md"), "utf8");
  const value = manifest.match(/^description: (.+)$/m)?.[1];
  assert.ok(value, `missing description for ${name}`);
  return value.startsWith('"') ? JSON.parse(value) : value;
});
let current;
const failures = [];
const text = messages => messages.map(message => typeof message.content === "string"
  ? message.content : JSON.stringify(message.content)).join("\n");
const gateway = http.createServer(async (req, res) => {
  try {
    let raw = "";
    for await (const part of req) raw += part;
    assert.equal(req.url, "/v1/chat/completions");
    const body = JSON.parse(raw), step = current.requests.length;
    current.requests.push(body);
    const prompt = text(body.messages);
    if (!step) {
      for (const description of descriptions) assert.ok(prompt.includes(description), "skill description absent from model request");
      const match = prompt.match(/<runtime_cli_capabilities>\s*([\s\S]*?)\s*<\/runtime_cli_capabilities>/);
      if (current.enabled) {
        assert.ok(match, "actual Pi did not render the capabilities section");
        current.capabilities = JSON.parse(match[1]);
        const available = current.capabilities.available;
        current.command = available.find(entry => entry.command === "pd-httpx")
          ?? available.find(entry => entry.command === "ffuf");
        assert.ok(current.command, "pd-httpx or ffuf must be available for this smoke");
        assert.equal(current.capabilities.skill.path, current.skillPath);
        const nikto = spawnSync("nikto", ["-Version"], { encoding: "utf8", timeout: 2500 });
        if (nikto.status !== 0) {
          assert.ok(!available.some(entry => entry.command === "nikto"), "failed nikto advertised as available");
          assert.ok(current.capabilities.unavailable.some(entry => entry.command === "nikto"));
        }
      } else assert.equal(match, null, "restricted Run advertised CLI capabilities");
    }
    let tool;
    if (current.enabled && step === 0) tool = { name: "read", arguments: { path: current.skillPath } };
    if (current.enabled && step === 1) {
      const output = text(body.messages.filter(message => message.role === "tool"));
      assert.ok(output.includes("## Recipes") && output.includes("## Outputs and ingestion"), "real read result missing");
      tool = { name: "bash", arguments: { command: current.command.command === "pd-httpx" ? "pd-httpx -version" : "ffuf -V" } };
    }
    if (current.enabled && step === 2) {
      const output = text(body.messages.filter(message => message.role === "tool").slice(-1));
      assert.ok(output.includes(current.command.version), "real Bash version result missing");
    }
    assert.ok(step < (current.enabled ? 3 : 1), "unexpected extra model turn");
    const delta = tool ? { role: "assistant", tool_calls: [{ index: 0, id: `call_${step}`, type: "function",
      function: { name: tool.name, arguments: JSON.stringify(tool.arguments) } }] }
      : { role: "assistant", content: "offline-capability-smoke-ok" };
    const chunk = { id: `smoke_${step}`, object: "chat.completion.chunk", created: 1, model: "fixture-model" };
    const payload = [{ ...chunk, choices: [{ index: 0, delta, finish_reason: null }] },
      { ...chunk, choices: [{ index: 0, delta: {}, finish_reason: tool ? "tool_calls" : "stop" }] }]
      .map(item => `data: ${JSON.stringify(item)}\n\n`).join("") + "data: [DONE]\n\n";
    res.writeHead(200, { "content-type": "text/event-stream", "content-length": Buffer.byteLength(payload) });
    res.end(payload);
  } catch (error) {
    failures.push(String(error));
    res.writeHead(400, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: { message: String(error) } }));
  }
});
await new Promise(resolveListen => gateway.listen(0, "127.0.0.1", resolveListen));
try {
  const results = [];
  for (const [name, bash, flag] of [["execute", true, "1"], ["flag-off", true, "0"], ["no-bash", false, "1"]]) {
    const home = join(directory, name), agentDir = join(home, ".pi/agent");
    mkdirSync(join(agentDir, "skills"), { recursive: true });
    for (const skill of skillNames) cpSync(join(skills, skill), join(agentDir, "skills", skill), { recursive: true });
    current = { enabled: bash && flag === "1", requests: [], skillPath: join(agentDir, "skills/dast-recon-scanner-cli/SKILL.md") };
    const args = [join(piRoot, "dist/cli.js"), "--mode", "json", "--no-extensions", "--no-mcp",
      "--no-context-files", "--no-prompt-templates", "--no-builtin-tools", "--no-session",
      "-e", join(dispatcher, "src/agent_dispatcher/agents/pi/provider.ts"), "-e", toolExtension,
      "--provider", "agent-dispatcher", "--model", "fixture-model", "--thinking", "off", "Run the offline fixture."];
    const completed = await new Promise((resolveChild, reject) => {
      const child = spawn(process.execPath, args, { cwd: home, env: {
        PATH: process.env.PATH, HOME: home, PI_CODING_AGENT_DIR: agentDir,
        PI_OFFLINE: "1", PI_TELEMETRY: "0", PI_MODEL_PROXY_POLICY: "direct",
        PI_API: "openai-completions", PI_BASE_URL: `http://127.0.0.1:${gateway.address().port}/v1`,
        PI_MODEL: "fixture-model", PI_API_KEY: "offline-fixture-only", PI_REASONING: "false",
        AGENT_DISPATCHER_DAST_CLI_CAPABILITIES: flag, SMOKE_BASH: bash ? "1" : "0",
      }, stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "", stderr = "";
      child.stdout.on("data", data => stdout += data); child.stderr.on("data", data => stderr += data);
      const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error(`Pi ${name} deadline`)); }, 30000);
      child.on("error", error => { clearTimeout(timer); reject(error); });
      child.on("close", code => { clearTimeout(timer); resolveChild({ code, stdout, stderr }); });
    });
    assert.deepEqual(failures, [], failures.join("\n"));
    assert.equal(completed.code, 0, completed.stderr);
    assert.equal(current.requests.length, current.enabled ? 3 : 1, completed.stdout + completed.stderr);
    const events = completed.stdout.split("\n").filter(line => line.startsWith("{")).map(line => JSON.parse(line));
    const final = events.filter(event => event.type === "message_end" && event.message?.role === "assistant").at(-1)?.message;
    assert.ok(final && final.stopReason !== "error", final?.errorMessage ?? completed.stdout);
    assert.ok(JSON.stringify(final).includes("offline-capability-smoke-ok"));
    results.push({ run: name, modelRequests: current.requests.length, capabilities: current.enabled,
      ...(current.command ? { command: current.command.command, version: current.command.version } : {}) });
  }
  console.log(JSON.stringify({ passed: true, actualPi: "1.4.0", skills: skillNames, results,
    validation: "scripted loopback model, actual read/Bash; not autonomous model choice", network: "loopback only" }));
} finally {
  gateway.closeAllConnections();
  await new Promise(resolveClose => gateway.close(resolveClose));
  rmSync(directory, { recursive: true, force: true });
}
