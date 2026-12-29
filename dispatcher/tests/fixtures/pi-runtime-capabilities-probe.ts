import assert from "node:assert/strict";
import { existsSync } from "node:fs";

const { installRuntimeCapabilities } = await import(process.env.CAPABILITIES_MODULE!);
const hooks: Record<string, any> = {};
let active = ["read"];
const pi = {
  on(name: string, hook: any) { hooks[name] = hook; },
  getActiveTools() { return active; },
};
installRuntimeCapabilities(pi);
const makeEvent = () => ({ systemPromptOptions: {
  sections: { existing: "keep existing context", runtime_cli_capabilities: "stale" } as Record<string, string>,
  skills: [{ name: "dast-recon-scanner-cli", filePath: process.env.SKILL_PATH!, disableModelInvocation: false }],
} });
const render = async () => {
  const event = makeEvent();
  await hooks.before_agent_start(event);
  assert.equal(event.systemPromptOptions.sections.existing, "keep existing context");
  return event;
};

process.env.AGENT_DISPATCHER_DAST_CLI_CAPABILITIES = "1";
assert.equal((await render()).systemPromptOptions.sections.runtime_cli_capabilities, undefined,
  "Runs without Bash must not advertise capabilities");

active = ["bash", "read"];
process.env.AGENT_DISPATCHER_DAST_CLI_CAPABILITIES = "0";
assert.equal((await render()).systemPromptOptions.sections.runtime_cli_capabilities, undefined,
  "Runs without the DAST execute flag must not advertise capabilities");

process.env.AGENT_DISPATCHER_DAST_CLI_CAPABILITIES = "1";
const data = JSON.parse((await render()).systemPromptOptions.sections.runtime_cli_capabilities ?? "null");
if (data) assert.equal(Boolean(data.skill), existsSync(process.env.SKILL_PATH!));

const event = makeEvent();
event.systemPromptOptions.skills = [];
await hooks.before_agent_start(event);
const withoutSkill = event.systemPromptOptions.sections.runtime_cli_capabilities;
if (data) assert.equal(JSON.parse(withoutSkill).skill, undefined);
else assert.equal(withoutSkill, undefined, "A missing manifest must not advertise capabilities");
process.stdout.write(JSON.stringify(data));
