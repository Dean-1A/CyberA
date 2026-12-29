# Slim DAST worker for the local agent-dispatcher stack.
#
# It does not start from the kali-linux-headless metapackage: it keeps the Pi
# runtime the dispatcher seeds from /home/kali/.pi/agent, plus the black-box web
# tools DAST actually calls.
#
# Build from dispatcher/ (the `skills` context is ../container):
#   docker buildx build --build-context skills=../container \
#     -f deploy/local_data/worker.Dockerfile -t cyberagent-dast-worker:local .
# Build from the upstream release tag, not the npm tarball. 6.8.0 fixes the
# already-exists -> retryable revision_conflict tool-error mapping that
# trapped agents in record_unknown retry loops.
# The archive digest plus npm ci keep both source and dependency inputs pinned.
ARG REA_COMMIT=160d821ac9a0310afcb8d1fc427862dd6508add5
ARG REA_ARCHIVE_SHA256=55ef3e3908c783a7ad7606354024dca9476b9ac044439d4d8df106c1d6498ca3
FROM node:22-bookworm-slim AS rea-builder
ARG REA_COMMIT
ARG REA_ARCHIVE_SHA256
WORKDIR /build/rea
# git is required by npm's patching step (patches/release-please is applied
# with `git apply` during install in 6.8.0).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 3 --connect-timeout 20 \
        "https://codeload.github.com/morluto/rea/tar.gz/${REA_COMMIT}" -o /tmp/rea.tar.gz \
    && printf '%s  %s\n' "$REA_ARCHIVE_SHA256" /tmp/rea.tar.gz | sha256sum -c - \
    && tar -xzf /tmp/rea.tar.gz --strip-components=1 -C /build/rea
# Lifecycle scripts are not needed for CLI/static analysis. In particular, do
# not fetch/build the optional Frida native addon or alter any agent settings.
# Keep other optional packages: the arm64 PTY/compiler/bundler need them.
RUN npm ci --ignore-scripts --no-audit --no-fund \
    && npm run build:cached \
    && mkdir -p /out \
    && npm pack --ignore-scripts --pack-destination /out \
    && tar -xzf /out/rea-agents-6.8.0.tgz -C /out \
    && npm prune --omit=dev --ignore-scripts --no-audit --no-fund \
    && mkdir -p /out/package/node_modules \
    && tar -C node_modules --exclude='./frida' -cf /out/production-dependencies.tar . \
    && tar -xf /out/production-dependencies.tar -C /out/package/node_modules \
    && printf '%s\n' "$REA_COMMIT" > /out/package/REA_COMMIT

# Binwalk 3 (REA's firmware region inspector) ships as source only; build the
# crates.io release with its own lockfile.
FROM rust:1.82-bookworm AS binwalk-builder
ARG BINWALK_VERSION=3.1.0
RUN apt-get update && apt-get install -y --no-install-recommends libfontconfig1-dev liblzma-dev \
    && rm -rf /var/lib/apt/lists/* \
    && cargo install binwalk --version "${BINWALK_VERSION}" --locked --root /out \
    && /out/bin/binwalk --version | grep -F "binwalk ${BINWALK_VERSION}"

FROM node:22-bookworm-slim AS worker

# Debian bookworm has no nikto package. DEBIAN_MIRROR can be overridden via
# --build-arg to use a regional apt mirror; nikto is cloned from upstream below.
ARG DEBIAN_MIRROR=http://deb.debian.org/debian

ENV DEBIAN_FRONTEND=noninteractive \
    PI_OFFLINE=1 \
    PI_TELEMETRY=0 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    PYTHONUNBUFFERED=1 \
    REA_JADX_MCP_JAR=/opt/jadx-headless-mcp/jadx-headless-mcp.jar \
    SHELL=/bin/bash

RUN if [ -n "${DEBIAN_MIRROR}" ] && [ "${DEBIAN_MIRROR}" != "http://deb.debian.org/debian" ]; then \
        sed -i "s|http://deb.debian.org/debian|${DEBIAN_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        git \
        jq \
        libnet-ssleay-perl \
        libpcap0.8 \
        nmap \
        perl \
        python3 \
        python3-pip \
        ripgrep \
        sqlmap \
        tar \
        unzip \
        wget \
        xauth \
        xvfb \
        xz-utils \
    && git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && printf '%s\n' '#!/bin/sh' 'exec perl /opt/nikto/program/nikto.pl "$@"' > /usr/local/bin/nikto \
    && chmod 0755 /usr/local/bin/nikto \
    && rm -rf /var/lib/apt/lists/*

# Pinned static CLIs. Versions match the tools the previous Kali image shipped
# where that image pinned them; httpx/naabu were previously apt packages.
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported arch: $TARGETARCH"; exit 1 ;; esac; \
    cd /tmp; \
    curl -fsSL -o ffuf.tgz "https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_${TARGETARCH}.tar.gz"; \
    tar -xzf ffuf.tgz ffuf && install -m 0755 ffuf /usr/local/bin/ffuf; \
    curl -fsSL -o httpx.zip "https://github.com/projectdiscovery/httpx/releases/download/v1.6.10/httpx_1.6.10_linux_${TARGETARCH}.zip"; \
    unzip -q httpx.zip httpx && install -m 0755 httpx /usr/local/bin/pd-httpx; \
    curl -fsSL -o nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v3.7.1/nuclei_3.7.1_linux_${TARGETARCH}.zip"; \
    unzip -q nuclei.zip nuclei && install -m 0755 nuclei /usr/local/bin/nuclei; \
    curl -fsSL -o katana.zip "https://github.com/projectdiscovery/katana/releases/download/v1.5.0/katana_1.5.0_linux_${TARGETARCH}.zip"; \
    unzip -q katana.zip katana && install -m 0755 katana /usr/local/bin/katana; \
    curl -fsSL -o naabu.zip "https://github.com/projectdiscovery/naabu/releases/download/v2.6.1/naabu_2.6.1_linux_${TARGETARCH}.zip"; \
    unzip -q naabu.zip naabu && install -m 0755 naabu /usr/local/bin/naabu; \
    curl -fsSL -o subfinder.zip "https://github.com/projectdiscovery/subfinder/releases/download/v2.6.6/subfinder_2.6.6_linux_${TARGETARCH}.zip"; \
    unzip -q subfinder.zip subfinder && install -m 0755 subfinder /usr/local/bin/subfinder; \
    curl -fsSL -o dalfox.tgz "https://github.com/hahwul/dalfox/releases/download/v2.12.0/dalfox-linux-${TARGETARCH}.tar.gz"; \
    tar -xzf dalfox.tgz && install -m 0755 "dalfox-linux-${TARGETARCH}" /usr/local/bin/dalfox; \
    rm -rf /tmp/*; \
    ffuf -V | grep -q '2.1.0'; \
    pd-httpx -version; \
    nuclei -version; \
    katana -version; \
    naabu -version; \
    subfinder -version; \
    dalfox version

RUN pip3 install --no-cache-dir --break-system-packages "dirsearch==0.5.0" \
    && dirsearch --version

# DAST prompt calls playwright for page interaction. Browsers live on a shared
# path so the kali runtime user can launch the browser installed at build time.
RUN npm install -g playwright@1.55.0 \
    && playwright install-deps chromium \
    && mkdir -p /opt/ms-playwright \
    && playwright install chromium \
    && chmod -R a+rX /opt/ms-playwright \
    && playwright --version

RUN npm install -g --ignore-scripts @earendil-works/pi-coding-agent@1.4.0 \
    && pi --version | grep -q '^1.4.0$' \
    && pi --help 2>&1 | grep -q -- "--session" \
    && pi --help 2>&1 | grep -q -- "--extension" \
    && pi --help 2>&1 | grep -q -- "--mode"

RUN useradd -m -s /bin/bash kali \
    # DAST workspace provisioning extracts materials into /home/user as kali.
    && mkdir -p /home/user && chown kali:kali /home/user
USER kali
ENV HOME=/home/kali
# Same packages the dispatcher setup copies out of the image profile.
# PI_OFFLINE=1 would block the npm fetch these installs need.
# Web Access keeps its fetch tools declared up front; its own web_search stays
# off because managed GLM search comes through PI_WEB_SEARCH_TOKEN.
# Local Fake-IP DNS answers every public name from 198.18.0.0/15 (a benchmark
# range); allowing it keeps fetch_content usable while real internal ranges stay blocked.
RUN PI_OFFLINE=0 PI_SKIP_VERSION_CHECK=1 pi install "npm:@sting8k/pi-vcc@0.10.2" \
    && PI_OFFLINE=0 PI_SKIP_VERSION_CHECK=1 pi install "npm:pi-web-access@0.44.0" \
    && python3 -c "import json, pathlib; p=json.loads((pathlib.Path.home()/'.pi/agent/settings.json').read_text()); assert any('pi-vcc' in str(x) for x in p.get('packages', [])); assert any('web-access' in str(x) for x in p.get('packages', []))" \
    && printf '%s\n' '{"webSearch":{"enabled":false},"toolActivation":"eager","ssrf":{"allowRanges":["198.18.0.0/15"]}}' > /home/kali/.pi/agent/web-search.json

# Nuclei without templates only fingerprints. curl, not git: git's GnuTLS
# handshake to github.com failed in this environment while curl did not.
RUN curl -fsSL --retry 5 --retry-delay 2 -o /tmp/nuclei-templates.tar.gz \
        https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz \
    && mkdir -p /home/kali/.local \
    && tar -xzf /tmp/nuclei-templates.tar.gz -C /home/kali/.local \
    && mv /home/kali/.local/nuclei-templates-main /home/kali/.local/nuclei-templates \
    && rm -f /tmp/nuclei-templates.tar.gz \
    && mkdir -p /home/kali/.config/nuclei /home/kali/workspace \
    && printf '%s\n' 'disable-update-check: true' 'update-template-dir: /home/kali/.local/nuclei-templates' \
        > /home/kali/.config/nuclei/config.yaml

# REA remains a regular CLI; do not run its interactive agent/MCP setup here.
# procps supplies ownership-safe ps; binutils enables optional offline objdump.
ARG REA_COMMIT
LABEL io.cyberagent.worker.rea.source="https://github.com/morluto/rea.git" \
      io.cyberagent.worker.rea.revision="${REA_COMMIT}"
USER root
RUN apt-get update && apt-get install -y --no-install-recommends procps binutils \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rea-builder /out/package /opt/rea
RUN printf '%s\n' '#!/bin/sh' 'exec node /opt/rea/scripts/rea.mjs "$@"' > /usr/local/bin/rea \
    && chmod 0755 /usr/local/bin/rea \
    && ln -s /usr/local/bin/rea /usr/local/bin/rea-agents \
    && rea --version \
    && rea --help > /dev/null

# One full JDK for every JVM tool REA drives: Ghidra 12.1 requires JDK 21+,
# and JADX, jadx-headless-mcp and Apktool run on it as well. Pinned Temurin
# build with the checksum Adoptium publishes for each architecture.
ARG JDK_RELEASE=jdk-21.0.13+9
ARG JDK_FILE_VERSION=21.0.13_9
ARG JDK_SHA256_AMD64=d7f5d5cf865a2902b70ff549b97586a7d3f234e016f041ab447ea740c7d66d1c
ARG JDK_SHA256_ARM64=e3522e707fc7dbe2a72c30746b1e7068301a0213ecd213d4491f35a14eb55578
ENV JAVA_HOME=/opt/jdk-21 \
    PATH=/opt/jdk-21/bin:$PATH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) jdk_arch=x64; sha="$JDK_SHA256_AMD64" ;; \
      arm64) jdk_arch=aarch64; sha="$JDK_SHA256_ARM64" ;; \
      *) echo "unsupported arch: $TARGETARCH"; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 --connect-timeout 20 -o /tmp/jdk.tar.gz \
      "https://github.com/adoptium/temurin21-binaries/releases/download/$(printf %s "$JDK_RELEASE" | sed 's/+/%2B/')/OpenJDK21U-jdk_${jdk_arch}_linux_hotspot_${JDK_FILE_VERSION}.tar.gz"; \
    printf '%s  %s\n' "$sha" /tmp/jdk.tar.gz | sha256sum -c -; \
    mkdir -p /opt/jdk-21; \
    tar -xzf /tmp/jdk.tar.gz --strip-components=1 -C /opt/jdk-21; \
    rm -f /tmp/jdk.tar.gz; \
    java -version 2>&1 | grep -q 'version "21'; \
    javac -version

# Android APK analysis: headless JADX on that JDK. The JVM is
# architecture-independent, so this works on arm64 even though upstream REA
# documents x64 for its Android guide; the smoke must still prove REA accepts it.
ARG JADX_VERSION=1.5.3
RUN curl -fsSL --retry 3 --connect-timeout 20 -o /tmp/jadx.zip \
        "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
    && mkdir -p /opt/jadx \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && rm -f /tmp/jadx.zip \
    && chmod 0755 /opt/jadx/bin/jadx /opt/jadx/bin/jadx-gui \
    && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && jadx --version | grep -q "${JADX_VERSION}"

# REA drives APK analysis through the jadx-headless-mcp engine, not the jadx
# CLI, and refuses to download it. Pin the exact release REA verifies against,
# with the digest published on the GitHub release (API asset digest).
ARG JADX_MCP_VERSION=0.7.1
ARG JADX_MCP_SHA256=6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75
RUN mkdir -p /opt/jadx-headless-mcp \
    && curl -fsSL --retry 3 --connect-timeout 20 -o /opt/jadx-headless-mcp/jadx-headless-mcp.jar \
        "https://github.com/1013503897/jadx-headless-mcp/releases/download/v${JADX_MCP_VERSION}/jadx-headless-mcp-${JADX_MCP_VERSION}-all.jar" \
    && printf '%s  %s\n' "$JADX_MCP_SHA256" /opt/jadx-headless-mcp/jadx-headless-mcp.jar | sha256sum -c - \
    && chmod 0444 /opt/jadx-headless-mcp/jadx-headless-mcp.jar

# Engines REA needs for the binary, package and image materials a DAST project
# may supply (see REA's README requirement table); REA never installs them.
# - Native ELF/PE/Mach-O services: Ghidra 12.1.x headless. Releases ship the
#   decompiler only for linux_x86_64, so arm64 builds it with the bundled
#   Gradle wrapper. Docs and bundled extension archives are dropped.
# - Firmware: Binwalk 3.1 (regions) and Unblob 26.6 (extraction) with the
#   extractors Unblob calls, including onekey's sasquatch for vendor SquashFS.
# - APK resources: Apktool. WASM: WABT 1.0.42 (the exact version REA checks).
# - Image and archive unpacking for inventory_materials.py: file, cpio,
#   squashfs-tools, 7z, zstd, lz4, bzip2, debugfs, simg2img (no upx: not in
#   bookworm; Unblob reports UPX-packed members as a missing extractor).
ARG GHIDRA_VERSION=12.1.4
ARG GHIDRA_BUILD_DATE=20260921
ARG GHIDRA_SHA256=ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db
ARG APKTOOL_VERSION=3.0.3
ARG APKTOOL_SHA256=dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423
ARG WABT_VERSION=1.0.42
ARG WABT_SHA256_AMD64=84895407a6bbb80e918f33b16b2fb2206021c150b6bc9ff6f761263a745ab131
ARG WABT_SHA256_ARM64=a7632c1cc66f70886441842ecf5a2ffa91a98c79e026059458451234ad013ea8
ARG SASQUATCH_RELEASE=sasquatch-v4.5.1-6
ARG SASQUATCH_SHA256_AMD64=efbc92bd27594e01211e1b582f105a463a0017360a0746a93de3f283906ade95
ARG SASQUATCH_SHA256_ARM64=28e57a4ff545da32a65c3e061ff8a51e5ebaa5d170985c49f0b3eef08923476e
ARG UNBLOB_VERSION=26.6.4
ENV GHIDRA_INSTALL_DIR=/opt/ghidra \
    REA_APKTOOL_COMMAND=/usr/local/bin/apktool \
    REA_BINWALK_COMMAND=/usr/local/bin/binwalk \
    REA_UNBLOB_COMMAND=/usr/local/bin/unblob \
    REA_WABT_BIN_DIRECTORY=/opt/wabt/bin
COPY --from=binwalk-builder /out/bin/binwalk /usr/local/bin/binwalk
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) wabt_arch=x64; wabt_sha="$WABT_SHA256_AMD64"; sq_sha="$SASQUATCH_SHA256_AMD64" ;; \
      arm64) wabt_arch=arm64; wabt_sha="$WABT_SHA256_ARM64"; sq_sha="$SASQUATCH_SHA256_ARM64" ;; \
      *) echo "unsupported arch: $TARGETARCH"; exit 1 ;; \
    esac; \
    cd /tmp; \
    curl -fsSL --retry 3 --connect-timeout 20 -o sasquatch.deb \
      "https://github.com/onekey-sec/sasquatch/releases/download/${SASQUATCH_RELEASE}/sasquatch_1.0_${TARGETARCH}.deb"; \
    printf '%s  %s\n' "$sq_sha" sasquatch.deb | sha256sum -c -; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        file cpio squashfs-tools p7zip-full zstd lz4 bzip2 lzop lziprecover unar \
        e2fsprogs erofs-utils partclone android-sdk-libsparse-utils libfontconfig1 python3-venv \
        ./sasquatch.deb; \
    rm -rf /var/lib/apt/lists/* sasquatch.deb; \
    # Own venv: Unblob's dependencies (newer cryptography) must not replace the
    # system packages dirsearch and sqlmap import. Link only the commands
    # Unblob runs by name.
    python3 -m venv /opt/unblob; \
    /opt/unblob/bin/pip install --no-cache-dir "unblob==${UNBLOB_VERSION}"; \
    for t in unblob jefferson ubireader_extract_files ubireader_extract_images; do \
      ln -s "/opt/unblob/bin/$t" "/usr/local/bin/$t"; \
    done; \
    curl -fsSL --retry 3 --connect-timeout 20 -o wabt.tar.gz \
      "https://github.com/WebAssembly/wabt/releases/download/${WABT_VERSION}/wabt-${WABT_VERSION}-linux-${wabt_arch}.tar.gz"; \
    printf '%s  %s\n' "$wabt_sha" wabt.tar.gz | sha256sum -c -; \
    mkdir -p /opt/wabt; \
    tar -xzf wabt.tar.gz --strip-components=1 -C /opt/wabt; \
    rm -f wabt.tar.gz; \
    mkdir -p /opt/apktool; \
    curl -fsSL --retry 3 --connect-timeout 20 -o /opt/apktool/apktool.jar \
      "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar"; \
    printf '%s  %s\n' "$APKTOOL_SHA256" /opt/apktool/apktool.jar | sha256sum -c -; \
    chmod 0444 /opt/apktool/apktool.jar; \
    printf '%s\n' '#!/bin/sh' 'exec java -jar /opt/apktool/apktool.jar "$@"' > /usr/local/bin/apktool; \
    chmod 0755 /usr/local/bin/apktool

RUN set -eu; \
    cd /tmp; \
    curl --http1.1 -fsSL --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 20 -o ghidra.zip \
      "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD_DATE}.zip"; \
    printf '%s  %s\n' "$GHIDRA_SHA256" ghidra.zip | sha256sum -c -; \
    unzip -q ghidra.zip -d /opt; \
    rm -f ghidra.zip; \
    mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra; \
    rm -rf /opt/ghidra/docs /opt/ghidra/Extensions/Ghidra /opt/ghidra/Extensions/Eclipse

RUN set -eu; \
    if [ "$TARGETARCH" = arm64 ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends g++ make; \
      wrapper_properties=/opt/ghidra/support/gradle/gradle-wrapper.properties; \
      if grep -q '^networkTimeout=' "$wrapper_properties"; then \
        sed -i 's/^networkTimeout=.*/networkTimeout=120000/' "$wrapper_properties"; \
      else \
        printf '\nnetworkTimeout=120000\n' >> "$wrapper_properties"; \
      fi; \
      proxy_url="${HTTPS_PROXY:-${HTTP_PROXY:-}}"; \
      if [ -n "$proxy_url" ]; then \
        proxy_authority="${proxy_url#*://}"; \
        proxy_authority="${proxy_authority##*@}"; \
        proxy_host="${proxy_authority%%:*}"; \
        proxy_port="${proxy_authority##*:}"; \
        export JAVA_TOOL_OPTIONS="-Dhttp.proxyHost=$proxy_host -Dhttp.proxyPort=$proxy_port -Dhttps.proxyHost=$proxy_host -Dhttps.proxyPort=$proxy_port"; \
      fi; \
      (cd /opt/ghidra/support/gradle && GRADLE_USER_HOME=/tmp/gradle ./gradlew --no-daemon buildNatives); \
      apt-get purge -y --auto-remove g++ make; \
      rm -rf /var/lib/apt/lists/* /tmp/gradle /root/.gradle; \
    fi; \
    find /opt/ghidra/Ghidra/Features/Decompiler -path '*/os/linux_*/decompile' -type f | grep -q .; \
    for t in file cpio unsquashfs sasquatch 7z zstd lz4 bzip2 lzop lziprecover unar debugfs simg2img; do command -v "$t" >/dev/null; done; \
    binwalk --version | grep -F 'binwalk 3.1.'; \
    unblob --version | grep -Fx "${UNBLOB_VERSION}"; \
    if unblob --show-external-dependencies | grep -F '✗'; then exit 1; fi; \
    python3 -c 'import OpenSSL, cryptography'; \
    dirsearch --version > /dev/null; \
    /opt/wabt/bin/wasm2wat --version | grep -Fx "${WABT_VERSION}"; \
    apktool --version | grep -F "${APKTOOL_VERSION}"

# Register REA's stdio MCP server for the Pi agent without its interactive
# setup command: Pi's built-in MCP reads <agent dir>/mcp.json.
#
# Tool exposure policy (Pi supports per-tool levels with wildcard patterns):
#   direct   - schema declared to the model (enters the prompt context)
#   deferred - not declared; the model loads it on demand via tool_search
#   hidden   - never declared, never callable
#
# REA 6.8.0 exposes 229 tools (~3.5 MB of schemas); declaring all of them
# dominated the first-turn context (~190k-250k input tokens observed) and
# amplified tool-selection confusion. The default is therefore deferred: only
# the DAST-relevant analysis surface is declared directly, everything else
# stays loadable through tool_search. The residual-unknown bookkeeping tools
# are hidden entirely: CyberAgent tracks investigation state through its own
# record_fact/Decide flow, no downstream consumer ever read REA unknowns, and
# the record_unknown retry loop of 2026-11-01 (111 identical calls) ran
# through exactly these tools.
RUN printf '%s\n' \
        '{' \
        '  "autoEnableCodemode": false,' \
        '  "mcpServers": {' \
        '    "rea": {' \
        '      "exposure": "deferred",' \
        '      "command": "node",' \
        '      "args": ["/opt/rea/scripts/rea.mjs", "mcp"],' \
        '      "toolExposure": {' \
        '        "record_unknown": "hidden",' \
        '        "update_unknown": "hidden",' \
        '        "list_unknowns": "hidden",' \
        '        "verify_unknown_resolution": "hidden",' \
        '        "analyze_javascript_application": "direct",' \
        '        "analyze_web_bundle": "direct",' \
        '        "export_web_scripts": "direct",' \
        '        "compare_javascript_export_shapes": "direct",' \
        '        "inspect_analysis_view": "direct",' \
        '        "get_evidence_bundle": "direct",' \
        '        "inspect_android_package": "direct",' \
        '        "decode_android_resources": "direct",' \
        '        "inspect_android_class": "direct",' \
        '        "inspect_android_method": "direct",' \
        '        "identify_flutter_build": "direct",' \
        '        "get_call_graph": "direct",' \
        '        "trace_feature": "direct",' \
        '        "open_binary": "direct",' \
        '        "close_binary": "direct",' \
        '        "binary_overview": "direct"' \
        '      }' \
        '    }' \
        '  }' \
        '}' > /home/kali/.pi/agent/mcp.json \
    && chown kali:kali /home/kali/.pi/agent/mcp.json \
    && chmod 0644 /home/kali/.pi/agent/mcp.json \
    && node -e 'const fs=require("fs"); const c=JSON.parse(fs.readFileSync("/home/kali/.pi/agent/mcp.json","utf8")); const t=c.mcpServers.rea.toolExposure; const direct=Object.entries(t).filter(([k,v])=>v==="direct"); if(direct.length!==16) throw new Error("expected 16 direct tools, got "+direct.length); if(t.record_unknown!=="hidden") throw new Error("record_unknown must be hidden");'
USER kali
RUN rea --version && ps -eo pid=,ppid= > /dev/null && objdump --version > /dev/null \
    && { rea doctor --provider ghidra --json > /tmp/rea-ghidra.json || { cat /tmp/rea-ghidra.json; exit 1; }; } \
    && rea inspect-apktool-client --json | grep -F '"3.0.3' \
    && rm -f /tmp/rea-ghidra.json

# Managed browser plugin: exact dependency graph, no runtime npm/browser downloads.
# Register only our wrapper; loading BetterWright's default extension would clash
# with CyberAgent's browser_login tool and use per-run ephemeral HOME.
USER root
COPY deploy/local_data/browser/package.json deploy/local_data/browser/package-lock.json /opt/cyberagent-browser/
COPY deploy/local_data/browser/patch-betterwright.mjs /opt/cyberagent-browser/
RUN cd /opt/cyberagent-browser \
    && npm ci --ignore-scripts --omit=optional --legacy-peer-deps --no-audit --no-fund \
    && node patch-betterwright.mjs \
    && node node_modules/playwright/cli.js install chromium \
    && command -v flock \
    && browser_executable="$(node -e 'process.stdout.write(require("playwright").chromium.executablePath())')" \
    && test -x "$browser_executable" \
    && ln -s "$browser_executable" /opt/cyberagent-browser/chromium \
    && chmod -R a+rX /opt/cyberagent-browser
COPY --chmod=0644 deploy/local_data/browser/extension.mjs \
    deploy/local_data/browser/browser-identity.mjs \
    deploy/local_data/browser/shared-extension.mjs \
    deploy/local_data/browser/session-extension.mjs \
    deploy/local_data/browser/identity-sessions.mjs \
    deploy/local_data/browser/trusted-state.mjs \
    deploy/local_data/browser/desktop-launch.mjs \
    deploy/local_data/browser/native-tools.mjs \
    deploy/local_data/browser/browser-service-protocol.mjs \
    deploy/local_data/browser/browser-service-core.mjs \
    deploy/local_data/browser/browser-service-backend.mjs \
    deploy/local_data/browser/browser-service-server.mjs \
    deploy/local_data/browser/browser-service-client.mjs /opt/cyberagent-browser/
LABEL io.cyberagent.worker.browser.package="betterwright" \
      io.cyberagent.worker.browser.version="2.9.1" \
      io.cyberagent.worker.browser.service="project-v2"
# The dast-recon-api-mapping scripts run from a per-attempt skill or work directory. Their
# manifests come from the `skills` named build context (see the build command at
# the top of this file).
COPY --from=skills dast/skills/dast-recon-api-mapping/scripts/package.json dast/skills/dast-recon-api-mapping/scripts/package-lock.json /opt/dast-recon-api-mapping/
RUN npm ci --prefix /opt/dast-recon-api-mapping --ignore-scripts --no-audit --no-fund --replace-registry-host=always
ENV NODE_PATH=/opt/dast-recon-api-mapping/node_modules \
    CHROMIUM=/opt/cyberagent-browser/chromium
# GitHub CLI for the dast-ops-intel-public skill: code/repo search and raw file
# reads authenticate from the run-injected GITHUB_TOKEN (gh reads it from env).
ARG GH_VERSION=2.105.0
RUN set -eu; \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported arch: $TARGETARCH"; exit 1 ;; esac; \
    curl -fsSL --retry 3 --connect-timeout 20 \
        -o /tmp/gh.tgz "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    tar -xzf /tmp/gh.tgz -C /tmp "gh_${GH_VERSION}_linux_${TARGETARCH}/bin/gh"; \
    install -m 0755 "/tmp/gh_${GH_VERSION}_linux_${TARGETARCH}/bin/gh" /usr/local/bin/gh; \
    rm -rf /tmp/gh.tgz "/tmp/gh_${GH_VERSION}_linux_${TARGETARCH}"; \
    gh --version | grep -q "${GH_VERSION}"
# Frontend JS deobfuscation & Webpack/Browserify module unpacking for DAST.
RUN npm install -g --ignore-scripts --no-audit --no-fund webcrack@2.16.0 \
    && webcrack --version | grep -q '^2\.16\.0$'
# Probe the installed CLI tools once, after every install step. Pi Runs read this
# manifest (agents/pi/runtime-capabilities.ts) instead of spawning probes.
COPY deploy/local_data/cli-capabilities.mjs /opt/cyberagent-cli/probe.mjs
RUN node /opt/cyberagent-cli/probe.mjs /opt/cyberagent-cli/capabilities.json \
    && node -e 'const m=require("/opt/cyberagent-cli/capabilities.json"); if (!m.available.some(e => e.command === "pd-httpx") || !m.available.some(e => e.command === "gh") || !m.available.some(e => e.command === "webcrack")) process.exit(1)'
USER kali
RUN node -e 'require("puppeteer-core")' && test -x "$CHROMIUM"
RUN node -e 'const fs=require("fs"); const p="/home/kali/.pi/agent/settings.json"; const s=JSON.parse(fs.readFileSync(p,"utf8")); s.extensions=[...(s.extensions||[]),"/opt/cyberagent-browser/extension.mjs"]; fs.writeFileSync(p,JSON.stringify(s));'

WORKDIR /home/kali/workspace
CMD ["sleep", "infinity"]
