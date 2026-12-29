ARG sdkVersion=3.13.6-slim-bookworm
FROM python:${sdkVersion}

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Optional mirrors for build hosts without fast public egress. Unset keeps the
# defaults. PYPI_FILES_MIRROR rewrites files.pythonhosted.org/packages/ in the
# lock (e.g. https://mirrors.aliyun.com/pypi/packages/); uv still verifies every
# file against the lock's sha256, so the installed set is unchanged.
ARG PIP_INDEX_URL
ARG PYPI_FILES_MIRROR

RUN python -m pip install --no-cache-dir ${PIP_INDEX_URL:+--index-url "$PIP_INDEX_URL"} uv==0.8.22

# Build from the repository root:
#   docker build -f dispatcher/Dockerfile -t agent-dispatcher:local .
WORKDIR /app
ENV UV_LINK_MODE=copy

# Install third-party dependencies first so source changes do not invalidate this layer.
COPY dispatcher/pyproject.toml dispatcher/uv.lock ./dispatcher/
COPY packages/dispatcher-contracts/pyproject.toml ./packages/dispatcher-contracts/pyproject.toml
WORKDIR /app/dispatcher
RUN if [ -n "$PYPI_FILES_MIRROR" ]; then \
        sed -i "s#https://files.pythonhosted.org/packages/#${PYPI_FILES_MIRROR%/}/#g" uv.lock; \
    fi
RUN --mount=type=cache,id=agent-dispatcher-uv,target=/root/.cache/uv \
    uv sync \
    --frozen \
    --package agent-dispatcher \
    --no-dev \
    --no-install-workspace

WORKDIR /app
COPY dispatcher/README.md ./dispatcher/
COPY packages/dispatcher-contracts ./packages/dispatcher-contracts
COPY dispatcher/src ./dispatcher/src

WORKDIR /app/dispatcher
RUN --mount=type=cache,id=agent-dispatcher-uv,target=/root/.cache/uv \
    uv sync \
    --frozen \
    --package agent-dispatcher \
    --no-dev

ENV PATH="/app/dispatcher/.venv/bin:${PATH}"

# Runtime config uses environment placeholders; secrets are injected at deploy time.
COPY dispatcher/deploy/dispatcher.dast.yaml /etc/agent-dispatcher/dispatcher.yaml
COPY container/dast/skills /etc/agent-dispatcher/dast-skills

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health', timeout=3)"

ENTRYPOINT ["agent-dispatcher"]
CMD ["--config", "/etc/agent-dispatcher/dispatcher.yaml", "--host", "0.0.0.0", "--port", "8090"]
