"""Offline REA acceptance in an unprivileged Worker, with synthetic inputs only.

Run from the dispatcher/ directory:
    python3 tests/docker/rea_smoke.py --image cyberagent-dast-worker:local

No model, target, Docker socket, host directory, or secret is exposed to the
container. It must keep working with a read-only root filesystem and no network.
"""

from __future__ import annotations

import argparse
import subprocess

PROBE = r'''
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

assert os.getuid() != 0, "Worker must run as its normal unprivileged user"
assert Path("/opt/rea/REA_COMMIT").read_text().strip() == "160d821ac9a0310afcb8d1fc427862dd6508add5"


def run(*args, timeout=90):
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError("Command failed: " + args[0] + "\n" + result.stderr[-4000:])
    return result.stdout


with tempfile.TemporaryDirectory(prefix="rea-worker-smoke-", dir="/tmp") as name:
    root = Path(name).resolve()
    assert root.parent == Path("/tmp").resolve()
    home = root / "home"
    home.mkdir()
    os.environ["HOME"] = str(home)
    assert re.search(r"\b6\.8\.0\b", run("rea", "--version"))
    assert "analyze-javascript-application" in run("rea", "--help")
    run("rea", "analyze-javascript-application", "--help")
    run("ps", "-eo", "pid=,ppid=")
    # Android provider readiness: the pinned jadx-headless-mcp engine must be
    # wired via REA_JADX_MCP_JAR and accepted by REA's own readiness check.
    # doctor exits non-zero while optional engines (Hopper/Ghidra/IDA) are
    # absent, so read its report without requiring exit code 0.
    doctor = json.loads(subprocess.run(
        ["rea", "doctor", "--json"], text=True, capture_output=True, timeout=90
    ).stdout)
    jadx_check = next(item for item in doctor["scope_checks"] if item["name"] == "jadx")
    assert jadx_check["ok"], "REA does not accept the pinned jadx-headless-mcp engine: " + jadx_check.get("detail", "")
    run("jadx", "--version")

    # Verify the shipped arm64/x64 PTY actually loads under the runtime Node,
    # rather than inferring native compatibility from a successful --help.
    run("node", "--input-type=module", "-e", r"""
import { createRequire } from 'node:module';
const require = createRequire('/opt/rea/package.json');
const pty = require('@lydell/node-pty');
const terminal = pty.spawn('/bin/sh', ['-c', 'printf REA_PTY_OK'], {
  name: 'xterm', cols: 80, rows: 24, cwd: '/tmp', env: process.env,
});
let output = '';
const timeout = setTimeout(() => { terminal.kill(); process.exit(1); }, 10000);
terminal.onData(data => { output += data; });
terminal.onExit(({ exitCode }) => {
  clearTimeout(timeout);
  if (exitCode !== 0 || !output.includes('REA_PTY_OK')) process.exit(1);
  process.stdout.write('REA_PTY_PASS\n');
});
""")

    fixture = root / "synthetic-app"
    fixture.mkdir()
    (fixture / "package.json").write_text(json.dumps({"name": "rea-smoke", "main": "main.js"}))
    # A static analyzer must inspect this source, never execute the throw.
    (fixture / "main.js").write_text("throw new Error('REA_SMOKE_MUST_NOT_EXECUTE');\nexports.answer = 42;\n")
    evidence = json.loads(run("rea", "analyze-javascript-application", str(fixture), "--json"))
    assert not evidence.get("error"), "REA returned an analysis error"
    normalized = evidence["normalized_result"]
    assert normalized["format"] == "directory"
    assert normalized["statistics"]["parsed_javascript_files"] >= 1
    assert normalized["statistics"]["parse_failures"] == 0
    assert normalized["graph"]["nodes"], "REA returned an empty static graph"

    architectures = json.loads(run("rea", "list-objdump-architectures", "--json"))
    assert not architectures.get("error"), "GNU objdump provider failed"
    assert architectures.get("normalized_result"), "No objdump architecture evidence"

    # Engines for binary, firmware, APK-resource and WASM materials, each driven
    # through REA itself on synthetic inputs.
    native = run("rea", "inspect", "/usr/bin/file", "--provider", "ghidra", "--json", timeout=300)
    assert "ghidra" in native.lower() and json.loads(native), "Ghidra did not analyze an ELF"
    firmware_root = root / "firmware-root" / "etc" / "nginx"
    firmware_root.mkdir(parents=True)
    (firmware_root / "nginx.conf").write_text("server { listen 8080; location /api/ { proxy_pass http://127.0.0.1:9000; } }\n")
    image = root / "firmware.squashfs"
    run("mksquashfs", str(root / "firmware-root"), str(image), "-noappend", "-quiet")
    regions = run("rea", "inspect-firmware-regions", str(image), "--json", timeout=180)
    assert "squashfs" in regions.lower(), "Binwalk did not find the SquashFS region"
    run("rea", "extract-firmware", str(image), str(root / "firmware-out"), "--json", timeout=180)
    assert any(path.name == "nginx.conf" for path in (root / "firmware-out").rglob("*")), "Unblob extracted nothing"
    wat = root / "module.wat"
    wat.write_text('(module (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))')
    run("/opt/wabt/bin/wat2wasm", str(wat), "-o", str(root / "module.wasm"))
    assert '"add"' in run("rea", "inspect-wasm-artifact", str(root / "module.wasm"), "--format", "json")
    assert "3.0.3" in run("rea", "inspect-apktool-client", "--json")

    # Real MCP stdio handshake: initialize must answer, tools/list must return
    # the REA catalog. This is what Pi's built-in MCP drives at run time.
    # Additionally prove the two acceptance properties of this worker image:
    # 6.8.0's duplicate-unknown rejection is non-retryable, and the residual
    # unknown bookkeeping tools are hidden from the Pi agent.
    import json as _json
    mcp_config = _json.loads(Path("/home/kali/.pi/agent/mcp.json").read_text())
    rea_exposure = mcp_config["mcpServers"]["rea"]
    assert rea_exposure["exposure"] == "deferred"
    assert rea_exposure["toolExposure"]["record_unknown"] == "hidden"
    assert sum(1 for v in rea_exposure["toolExposure"].values() if v == "direct") == 16
    mcp = subprocess.Popen(
        ["node", "/opt/rea/scripts/rea.mjs", "mcp"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        request = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "rea-worker-smoke", "version": "0.0.0"},
            },
        }
        mcp.stdin.write(json.dumps(request) + "\n")
        mcp.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        mcp.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n")
        mcp.stdin.flush()
        deadline = __import__("time").monotonic() + 60
        initialized = tools = False
        while __import__("time").monotonic() < deadline and not (initialized and tools):
            line = mcp.stdout.readline()
            if not line:
                break
            message = json.loads(line)
            if message.get("id") == 1:
                assert "result" in message, "MCP initialize failed"
                assert message["result"].get("serverInfo", {}).get("name", "").lower().startswith("rea")
                initialized = True
            if message.get("id") == 2:
                names = [tool["name"] for tool in message["result"]["tools"]]
                assert names, "REA MCP server exposed no tools"
                tools = True
        assert initialized and tools, "MCP handshake incomplete"
        print("REA_MCP_TOOLS", len(names))

        # Duplicate residual-unknown registration must fail permanently with
        # actionable guidance, not as a retryable revision conflict.
        def tool_call(idx, name, arguments):
            mcp.stdin.write(json.dumps({
                "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }) + "\n")
            mcp.stdin.flush()
            while True:
                line = mcp.stdout.readline()
                if not line:
                    return None
                message = json.loads(line)
                if message.get("id") == idx:
                    return message

        valid_unknown = {
            "question": "smoke: what signs the synthetic bundle?",
            "severity": "low",
            "domain": "identity",
            "required_authority": "shipped-artifact",
            "required_confidence": "observed",
            "required_environment": None,
            "recommended_probes": [
                {"operation": "analyze_javascript_application",
                 "rationale": "inspect the synthetic fixture"}
            ],
            "relationships": [],
        }
        first = tool_call(3, "record_unknown", valid_unknown)
        assert first and "result" in first, "initial record_unknown returned no answer"
        first_value = json.loads(first["result"]["content"][0]["text"])
        assert "result" in first_value, first_value
        duplicate = tool_call(4, "record_unknown", valid_unknown)
        assert duplicate and "result" in duplicate, "duplicate record_unknown returned no answer"
        dup_text = duplicate["result"]["content"][0]["text"]
        duplicate_error = json.loads(dup_text)["error"]
        assert duplicate_error["code"] == "invalid_request", duplicate_error
        assert duplicate_error["retryable"] is False, duplicate_error
        assert "update_unknown" in duplicate_error["message"], duplicate_error
        print("REA_DUPLICATE_UNKNOWN_NON_RETRYABLE")
    finally:
        mcp.kill()
        mcp.wait(timeout=10)

print("REA_WORKER_SMOKE_PASS: pinned fork; unprivileged CLI; native PTY; inert JavaScript analysis; GNU objdump; Ghidra ELF; Binwalk/Unblob firmware; WABT; Apktool; MCP stdio handshake; network disabled")'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="cyberagent-dast-worker:local")
    args = parser.parse_args()
    command = [
        "docker", "run", "--rm", "-i", "--init", "--network", "none",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--tmpfs", "/tmp:rw,nosuid,size=1g", "--entrypoint", "python3",
        args.image, "-",
    ]
    return subprocess.run(command, input=PROBE, text=True, timeout=900).returncode


if __name__ == "__main__":
    raise SystemExit(main())
