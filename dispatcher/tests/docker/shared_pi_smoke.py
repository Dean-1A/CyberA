"""Two real Pi 1.4 sessions sharing Chromium; synthetic loopback site only.

Uses an existing full worker image, no pulls, host secrets, or external network.
"""
import argparse
import json
import subprocess
import uuid
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2] / "deploy/local_data/browser"
    name = "shared-pi-smoke-" + uuid.uuid4().hex
    command = [
        "docker", "run", "--pull=never", "--rm", "--init", "--name", name,
        "--label", "io.cyberagent.validation=" + name,
        "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--shm-size", "512m",
        "--tmpfs", "/tmp:rw,nosuid,size=1g",
        "-e", "HOME=/tmp",
        "-e", "XDG_CACHE_HOME=/tmp/.cache",
        "-e", "XDG_CONFIG_HOME=/tmp/.config",
        "-e", "CYBER_AGENT_BROWSER_FIXTURE=1",
        "-e", "CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX=disabled",
    ]
    # Production browser service modules come from the built candidate, not the
    # working tree. Only the fixture and probe are mounted, explicitly read-only.
    for filename in ("shared-pi-fixture.mjs", "shared-pi-probe.mjs"):
        file = source / filename
        assert file.is_file() and file.resolve().parent == source.resolve()
        command += ["--mount", f"type=bind,src={file},dst=/opt/cyberagent-browser/{filename},readonly"]
    command += ["--entrypoint", "node", args.image, "/opt/cyberagent-browser/shared-pi-fixture.mjs"]
    try:
        return subprocess.run(command, timeout=300).returncode
    finally:
        check = subprocess.run(["docker", "inspect", name], text=True, capture_output=True, timeout=15)
        if check.returncode == 0:
            container = json.loads(check.stdout)[0]
            assert container["Name"] == "/" + name
            assert container["Config"]["Labels"]["io.cyberagent.validation"] == name
            subprocess.run(["docker", "rm", "-f", name], check=True, timeout=30)


if __name__ == "__main__":
    raise SystemExit(main())
