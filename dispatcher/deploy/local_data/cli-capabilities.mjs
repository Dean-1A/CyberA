// Build-time probe for the DAST Worker image. Records which CLI tools on PATH
// actually run, so each Pi Run reads this fixed manifest instead of spawning
// probes. Usage: node cli-capabilities.mjs <output.json>
import { spawnSync } from "node:child_process";
import { accessSync, constants, mkdirSync, statSync, writeFileSync } from "node:fs";
import { delimiter, dirname, resolve } from "node:path";

const VERSION = /(?<![\d.])v?(\d{1,4}\.\d{1,4}(?:\.\d{1,4})?)(?![\d.])/;
const ANSI = /\x1b\[[0-9;]*m/g;
// ProjectDiscovery httpx is installed only as pd-httpx: Python packages can
// ship an unrelated `httpx` console script.
const PROBES = [
  ["pd-httpx", "-version"],
  ["nuclei", "-version"],
  ["katana", "-version"],
  ["ffuf", "-V"],
  ["dalfox", "version"],
  ["nmap", "--version"],
  ["naabu", "-version"],
  ["subfinder", "-version"],
  ["sqlmap", "--version"],
  ["nikto", "-Version"],
  ["dirsearch", "--version"],
  ["rea", "--version"],
  ["webcrack", "--version"],
  ["gh", "--version"],
];

function executable(command) {
  for (const directory of (process.env.PATH ?? "").split(delimiter)) {
    const path = resolve(directory || process.cwd(), command);
    try {
      accessSync(path, constants.X_OK);
      if (statSync(path).isFile()) return path;
    } catch { /* This PATH entry does not provide an executable. */ }
  }
}

function probe(command, flag) {
  const path = executable(command);
  if (!path) return { command, reason: "not_installed" };
  // Version flags only: no target, shell interpolation, scanning or dependency setup.
  // ProjectDiscovery tools print their version to stderr.
  const result = spawnSync(path, [flag], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 10_000, killSignal: "SIGKILL", maxBuffer: 65_536,
  });
  const version = result.status === 0
    ? `${result.stdout}\n${result.stderr}`.replace(ANSI, "").match(VERSION)?.[1]
    : undefined;
  return version ? { command, path, version } : { command, reason: "version_probe_failed" };
}

const output = process.argv[2];
if (!output) throw new Error("usage: cli-capabilities.mjs <output.json>");
const results = PROBES.map(([command, flag]) => probe(command, flag));
const manifest = {
  available: results.filter(result => "version" in result),
  unavailable: results.filter(result => "reason" in result),
};
mkdirSync(dirname(resolve(output)), { recursive: true });
writeFileSync(output, `${JSON.stringify(manifest, null, 2)}\n`);
process.stdout.write(`${JSON.stringify(manifest)}\n`);
