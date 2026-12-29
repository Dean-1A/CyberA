from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "deploy/local_data/worker.Dockerfile"
CONFIG = ROOT / "deploy/dispatcher.dast.yaml"


def test_local_worker_drops_kali_bulk_and_keeps_dast_tools():
    text = DOCKERFILE.read_text()
    recipe = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    assert "kali-linux-headless" not in recipe
    assert "kalilinux/kali-rolling" not in recipe
    for dropped in ("bloodyad", "netexec", "pwntools", "hacktricks", "vulhub"):
        assert dropped not in recipe
    for required in (
        "ffuf_2.1.0",
        "httpx_1.6.10",
        "nmap",
        "playwright@1.55.0",
        "ripgrep",
        "jq",
        "nuclei_3.7.1",
        "nuclei-templates",
        "subfinder_2.6.6",
        "sqlmap",
        "ARG DEBIAN_MIRROR=http://deb.debian.org/debian",
        "github.com/sullo/nikto.git",
        "dirsearch==0.5.0",
        "webcrack@2.16.0",
        "@earendil-works/pi-coding-agent@1.4.0",
        "npm:@sting8k/pi-vcc@0.10.2",
        ".pi/agent/settings.json",
    ):
        assert required in text, required


def test_local_worker_pins_requested_rea_fork_and_keeps_locked_runtime_dependencies():
    text = DOCKERFILE.read_text()
    assert "ARG REA_COMMIT=160d821ac9a0310afcb8d1fc427862dd6508add5" in text
    assert "ARG REA_ARCHIVE_SHA256=55ef3e3908c783a7ad7606354024dca9476b9ac044439d4d8df106c1d6498ca3" in text
    assert "https://codeload.github.com/morluto/rea/tar.gz/${REA_COMMIT}" in text
    assert "sha256sum -c -" in text
    assert "npm ci --ignore-scripts" in text
    assert "npm run build:cached" in text
    assert "npm pack --ignore-scripts" in text
    assert "npm prune --omit=dev --ignore-scripts" in text
    assert "COPY --from=rea-builder /out/package /opt/rea" in text
    assert 'exec node /opt/rea/scripts/rea.mjs "$@"' in text
    assert "io.cyberagent.worker.rea.revision" in text
    assert "procps binutils" in text
    assert "rea --version" in text
    assert "rea --help" in text
    assert "openjdk-17-jdk-headless" not in text  # one JDK: pinned Temurin 21
    assert "ARG JDK_RELEASE=jdk-21.0.13+9" in text
    assert "JAVA_HOME=/opt/jdk-21" in text
    assert "ARG JADX_VERSION=1.5.3" in text
    assert "skylot/jadx/releases/download/v${JADX_VERSION}" in text
    assert "ARG JADX_MCP_VERSION=0.7.1" in text
    assert "1013503897/jadx-headless-mcp/releases/download/v${JADX_MCP_VERSION}" in text
    assert "6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75" in text
    assert "REA_JADX_MCP_JAR=/opt/jadx-headless-mcp/jadx-headless-mcp.jar" in text
    assert "npm install -g rea-agents" not in text
    assert "rea setup" not in text
    assert "rea update" not in text
    # REA needs optional runtime packages; the independent browser install does not.
    rea_builder = text.split("AS rea-builder", 1)[1].split("FROM ", 1)[0]
    assert "--omit=optional" not in rea_builder


def test_local_worker_registers_rea_mcp_for_the_pi_agent_without_setup():
    text = DOCKERFILE.read_text()
    assert "/home/kali/.pi/agent/mcp.json" in text
    assert '"/opt/rea/scripts/rea.mjs", "mcp"' in text
    # Interactive setup must stay unused: it rewrites agent configs and may
    # prompt for commercial tool installs.
    assert "rea setup" not in text
    assert "rea update" not in text
    # The run-home seed must copy the registration or Pi's MCP never sees it.
    assert "/home/kali/.pi/agent/mcp.json /home/kali/.pi/agent/web-search.json" in CONFIG.read_text()
    assert '"exposure": "deferred"' in text
    # A bounded, DAST-relevant subset is declared to the model; everything else
    # loads on demand via tool_search instead of flooding the prompt context.
    assert '"toolExposure": {' in text
    direct = [
        line.split(":")[0].strip().strip("'\" ")
        for line in text.splitlines()
        if ": \"direct\"" in line and not line.strip().startswith("#")
    ]
    assert len(direct) == 16, direct
    assert "analyze_javascript_application" in direct
    assert "get_evidence_bundle" in direct
    # The residual-unknown bookkeeping duplicates CyberAgent's own
    # record_fact/Decide flow and carried the 2026-11-01 retry loop.
    for hidden_tool in (
        "record_unknown",
        "update_unknown",
        "list_unknowns",
        "verify_unknown_resolution",
    ):
        assert f'"{hidden_tool}": "hidden"' in text


def test_cli_capability_manifest_is_probed_after_every_tool_install():
    text = DOCKERFILE.read_text()
    # ProjectDiscovery httpx has one supported name; Python may own `httpx`.
    assert "install -m 0755 httpx /usr/local/bin/pd-httpx" in text
    assert "/usr/local/bin/httpx" not in text
    probe = text.index("node /opt/cyberagent-cli/probe.mjs /opt/cyberagent-cli/capabilities.json")
    assert probe > text.rindex("pip3 install")
    assert probe > text.rindex("npm ci")
    assert probe < text.index("USER kali", probe)


def test_local_worker_build_context_excludes_local_files_and_secrets():
    ignore = ROOT / "deploy/local_data/worker.Dockerfile.dockerignore"
    rules = [line.strip() for line in ignore.read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert rules == [
        "**",
        "!deploy/",
        "!deploy/local_data/",
        "!deploy/local_data/cli-capabilities.mjs",
        "!deploy/local_data/browser/",
        "!deploy/local_data/browser/package.json",
        "!deploy/local_data/browser/package-lock.json",
        "!deploy/local_data/browser/patch-betterwright.mjs",
        "!deploy/local_data/browser/extension.mjs",
        "!deploy/local_data/browser/browser-identity.mjs",
        "!deploy/local_data/browser/shared-extension.mjs",
        "!deploy/local_data/browser/session-extension.mjs",
        "!deploy/local_data/browser/identity-sessions.mjs",
        "!deploy/local_data/browser/trusted-state.mjs",
        "!deploy/local_data/browser/desktop-launch.mjs",
        "!deploy/local_data/browser/native-tools.mjs",
        "!deploy/local_data/browser/browser-service-protocol.mjs",
        "!deploy/local_data/browser/browser-service-core.mjs",
        "!deploy/local_data/browser/browser-service-backend.mjs",
        "!deploy/local_data/browser/browser-service-server.mjs",
        "!deploy/local_data/browser/browser-service-client.mjs",
    ]
    # dast-recon-api-mapping manifests come from cyber-agent via the `skills` named context.
    assert (
        "COPY --from=skills dast/skills/dast-recon-api-mapping/scripts/package.json "
        "dast/skills/dast-recon-api-mapping/scripts/package-lock.json /opt/dast-recon-api-mapping/"
    ) in DOCKERFILE.read_text()


def test_project_browser_service_profile_runs_on_its_own_pi_worker():
    import yaml

    config = yaml.safe_load(CONFIG.read_text())
    plain = config["runtime_profiles"]["dast-local"]
    browser = config["runtime_profiles"]["dast-project-browser"]
    worker = config["worker_profiles"]["pi-browser"]
    assert "options" not in plain
    assert set(config["worker_profiles"]) == {"pi-primary", "pi-browser"}
    assert config["worker_profiles"]["pi-primary"]["runtime_profiles"] == ["dast-local"]
    assert worker["runtime_profiles"] == ["dast-project-browser"]
    assert worker["env"] == {"PI_AGENT_DIR_SEED": "/tmp/pi-agent-home/.pi/agent"}
    assert browser["image"].endswith(":-cyberagent-dast-worker:project-browser-recorded}")
    assert browser["env"]["CYBER_AGENT_BROWSER_SERVICE"] == "1"
    assert browser["env"]["CYBER_AGENT_BROWSER_LAUNCH_MODE"] == "desktop"
    assert browser["options"]["browser_state_volume"] is True
    assert browser["options"]["command"] == ["node", "/opt/cyberagent-browser/browser-service-server.mjs"]
    assert browser["setup_commands"][0].startswith("mkdir -p /tmp/pi-agent-home/.pi/agent && cp -a ")
    assert "mkdir -p /home/user && chown kali:kali /home/user" in DOCKERFILE.read_text()


def test_project_browser_has_one_unversioned_service_profile():
    import yaml

    config = yaml.safe_load(CONFIG.read_text())
    services = [name for name, profile in config["runtime_profiles"].items()
                if profile.get("env", {}).get("CYBER_AGENT_BROWSER_SERVICE") == "1"]
    assert services == ["dast-project-browser"]


def test_local_worker_ships_pinned_engines_for_binary_package_and_image_materials():
    # REA never installs its engines; each one the dast-recon-artifact-reverse (REA) skill relies on is pinned
    # by version and digest, and REA is pointed at it through its own variables.
    text = DOCKERFILE.read_text()
    for pin in (
        "ARG GHIDRA_VERSION=12.1.4",
        "ARG GHIDRA_SHA256=ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db",
        "ARG APKTOOL_SHA256=dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423",
        "ARG WABT_VERSION=1.0.42",
        "ARG BINWALK_VERSION=3.1.0",
        'cargo install binwalk --version "${BINWALK_VERSION}" --locked',
        "ARG UNBLOB_VERSION=26.6.4",
        "ARG SASQUATCH_SHA256_AMD64=",
    ):
        assert pin in text, pin
    for variable in ("GHIDRA_INSTALL_DIR=/opt/ghidra", "REA_APKTOOL_COMMAND=/usr/local/bin/apktool",
                     "REA_BINWALK_COMMAND=/usr/local/bin/binwalk", "REA_UNBLOB_COMMAND=/usr/local/bin/unblob",
                     "REA_WABT_BIN_DIRECTORY=/opt/wabt/bin"):
        assert variable in text, variable
    # Releases ship no linux_arm_64 decompiler; arm64 builds it, and the build
    # fails unless a Linux decompiler is present for the image's architecture.
    assert "./gradlew --no-daemon buildNatives" in text
    assert "-path '*/os/linux_*/decompile'" in text
    # Unblob lives in its own venv so it cannot replace system packages
    # (its cryptography broke dirsearch's pyOpenSSL), and every extractor it
    # names must be present.
    assert "python3 -m venv /opt/unblob" in text
    assert "--break-system-packages \"unblob" not in text
    assert "--show-external-dependencies" in text
    assert "rea doctor --provider ghidra --json" in text
    assert "rea inspect-apktool-client --json" in text
