# DAST worker 的底层：Node 22 上的 Pi 运行时。
# 不包含浏览器、编译器或 Docker。container/dast 镜像 FROM 本镜像后再加 Web 工具。
# Node 默认使用公开镜像，可用 NODE_BASE_IMAGE 指定部署镜像源；
# Debian 与 npm 默认使用公开上游源，可选通过 APT_MIRROR / NPM_REGISTRY 覆盖。
ARG NODE_BASE_IMAGE=node:22-bookworm-slim
FROM ${NODE_BASE_IMAGE}

ARG PI_VERSION=1.4.0
ARG PI_VCC_VERSION=0.10.2
ARG APT_MIRROR
ARG NPM_REGISTRY

RUN if [ -n "${APT_MIRROR:-}" ]; then \
        mirror="${APT_MIRROR%/}"; \
        case "$mirror" in http://*|https://*) ;; *) mirror="http://${mirror}" ;; esac; \
        sed -i "s#http://deb.debian.org#${mirror}#g" /etc/apt/sources.list.d/debian.sources; \
    fi \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
       ca-certificates curl git jq python3 \
    && rm -rf /var/lib/apt/lists/*

# 安装在 /root/.pi/agent；Dispatcher 以 PI_AGENT_DIR_SEED 把它复制进每个 Run 自己的
# agent 目录。MCP 由 Pi 内置支持，不再安装 pi-mcp-adapter。
RUN if [ -n "${NPM_REGISTRY:-}" ]; then export npm_config_registry="$NPM_REGISTRY"; fi \
    && npm install -g --ignore-scripts @earendil-works/pi-coding-agent@${PI_VERSION} \
    && PI_SKIP_VERSION_CHECK=1 pi install "npm:@sting8k/pi-vcc@${PI_VCC_VERSION}" \
    && jq '.enableInstallTelemetry = false' /root/.pi/agent/settings.json > /tmp/pi-settings.json \
    && mv /tmp/pi-settings.json /root/.pi/agent/settings.json

# 运行时不做版本检查、模型目录刷新与遥测。
ENV PI_SKIP_VERSION_CHECK=1 \
    PI_OFFLINE=1 \
    PI_TELEMETRY=0

RUN set -eu; \
    node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 19) ? 0 : 1)'; \
    pi --version | grep -qx "${PI_VERSION}"; \
    jq -e '[.packages[]? | (if type=="string" then . else .source end)] | map(test("pi-vcc")) | any' \
      /root/.pi/agent/settings.json >/dev/null; \
    ! jq -e '[.packages[]? | (if type=="string" then . else .source end)] | map(test("mcp-adapter")) | any' \
      /root/.pi/agent/settings.json >/dev/null

WORKDIR /workspace
