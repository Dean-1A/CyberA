ARG sdkVersion=3.13.6-slim-bookworm
ARG NODE_IMAGE=node:22-bookworm-slim
# Optional mirrors for build hosts without fast public egress. Unset keeps public upstream defaults.
ARG NPM_REGISTRY
ARG PIP_INDEX_URL
ARG UV_DEFAULT_INDEX
ARG APT_MIRROR

# Build from the repository root:
#   docker build -f deploy/images/server.Dockerfile -t cyber-agent:local .
# Node is only used during build; built static assets are bundled into the server wheel.
FROM ${NODE_IMAGE} AS frontend-builder
ARG NPM_REGISTRY
WORKDIR /build
COPY server/scripts/local/frontend.sh ./server/scripts/local/frontend.sh
COPY web/package.json web/package-lock.json ./web/
RUN --mount=type=cache,id=cyber-agent-npm,target=/root/.npm \
    if [ -n "${NPM_REGISTRY:-}" ]; then export npm_config_registry="$NPM_REGISTRY"; fi \
    && bash server/scripts/local/frontend.sh ci
COPY web ./web
RUN bash server/scripts/local/frontend.sh build

# Export runtime dependencies from metadata and lockfile only.
FROM python:${sdkVersion} AS dependency-exporter
ARG PIP_INDEX_URL
ARG UV_DEFAULT_INDEX
WORKDIR /build
RUN if [ -z "${PIP_INDEX_URL:-}" ]; then unset PIP_INDEX_URL; fi \
    && python -m pip install --no-cache-dir ${PIP_INDEX_URL:+--index-url "$PIP_INDEX_URL"} uv==0.8.22
COPY server/pyproject.toml server/uv.lock ./server/
COPY packages/dispatcher-contracts/pyproject.toml ./packages/dispatcher-contracts/pyproject.toml
WORKDIR /build/server
RUN if [ -z "${UV_DEFAULT_INDEX:-}" ]; then unset UV_DEFAULT_INDEX; fi \
    && uv export --frozen --no-dev --no-emit-project --no-emit-package agent-dispatcher-contracts --format requirements-txt > /build/runtime-requirements.txt

# Build server and shared contract wheels from this repository.
FROM dependency-exporter AS wheel-builder
ARG UV_DEFAULT_INDEX
ENV UV_LINK_MODE=copy
WORKDIR /build
COPY server/setup.py server/MANIFEST.in server/README.md ./server/
COPY packages/dispatcher-contracts ./packages/dispatcher-contracts
COPY server/cyber_agent ./server/cyber_agent
COPY --from=frontend-builder /build/web/dist ./web/dist
RUN --mount=type=cache,id=cyber-agent-uv,target=/root/.cache/uv \
    if [ -z "${UV_DEFAULT_INDEX:-}" ]; then unset UV_DEFAULT_INDEX; fi \
    && uv build --wheel --out-dir /build/dist server \
    && uv build --wheel --out-dir /build/dist packages/dispatcher-contracts

FROM python:${sdkVersion} AS runtime
ARG APT_MIRROR
ARG PIP_INDEX_URL

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CYBER_AGENT_DATA_DIR=/data

WORKDIR /app

# HTTPS 证书；Server 不调用外部命令。
# ca-certificates 在本层才安装，所以可选的 Debian 镜像需支持 http。
RUN if [ -n "${APT_MIRROR:-}" ]; then \
        mirror="${APT_MIRROR%/}"; \
        case "$mirror" in http://*|https://*) ;; *) mirror="http://${mirror}" ;; esac; \
        sed -i "s#http://deb.debian.org#${mirror}#g" /etc/apt/sources.list.d/debian.sources; \
    fi \
    && apt-get -o Acquire::Retries=3 update \
    && apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 先安装第三方依赖；前后端源码变化不会使这一层失效。
COPY --from=dependency-exporter /build/runtime-requirements.txt /tmp/runtime-requirements.txt
RUN --mount=type=cache,id=cyber-agent-pip,target=/root/.cache/pip \
    if [ -z "${PIP_INDEX_URL:-}" ]; then unset PIP_INDEX_URL; fi \
    && python -m pip install ${PIP_INDEX_URL:+--index-url "$PIP_INDEX_URL"} -r /tmp/runtime-requirements.txt \
    && rm /tmp/runtime-requirements.txt

# 最后只安装本仓 wheel；不包含 Node CLI、uv 或构建目录。浏览器只在 Worker 中运行。
COPY --from=wheel-builder /build/dist/*.whl /wheels/
RUN python -m pip install --no-cache-dir --no-deps /wheels/*.whl \
    && rm -rf /wheels \
    && mkdir -p /data

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"

ENTRYPOINT ["cyber-agent"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
