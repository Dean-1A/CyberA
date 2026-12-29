import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { existsSync, readFileSync } from "node:fs";

// Written once at image build by deploy/local_data/cli-capabilities.mjs; images
// without it advertise nothing rather than guess.
const MANIFEST = "/opt/cyberagent-cli/capabilities.json";

function manifest(path: string): { available: unknown[]; unavailable: unknown[] } | undefined {
  try {
    const { available, unavailable } = JSON.parse(readFileSync(path, "utf8"));
    if (Array.isArray(available) && Array.isArray(unavailable)) return { available, unavailable };
  } catch { /* A missing or unreadable manifest is not a capability. */ }
}

export function installRuntimeCapabilities(pi: ExtensionAPI) {
  pi.on("before_agent_start", async (event) => {
    const sections = event.systemPromptOptions.sections;
    delete sections.runtime_cli_capabilities;
    if (process.env.AGENT_DISPATCHER_DAST_CLI_CAPABILITIES !== "1" || !pi.getActiveTools().includes("bash")) return;
    const capabilities = manifest(process.env.AGENT_DISPATCHER_CLI_CAPABILITIES_FILE || MANIFEST);
    if (!capabilities) return;
    const skill = event.systemPromptOptions.skills.find(
      (entry) => entry.name === "dast-recon-scanner-cli" && !entry.disableModelInvocation && existsSync(entry.filePath),
    );
    sections.runtime_cli_capabilities = JSON.stringify({
      ...(skill ? { skill: { name: skill.name, path: skill.filePath } } : {}),
      ...capabilities,
    }, null, 2);
  });
}
