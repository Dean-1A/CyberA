# DAST worker：在 worker-base 上加 Web/网络工具与 Playwright/Chromium。
# 本地 build.sh 传入 worker-base:local。
ARG WORKER_BASE_IMAGE=worker-base:local
FROM ${WORKER_BASE_IMAGE}

ARG FFUF_VERSION=2.1.0

# libatomic1: Playwright's bundled arm64 node links it.
RUN apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
       wget unzip zip netcat-openbsd dnsutils \
       ripgrep fd-find nmap openssl \
       file binutils xz-utils zstd bzip2 cpio squashfs-tools p7zip-full \
       python3-pip sqlite3 \
       libatomic1 \
    && ln -sf "$(command -v fdfind)" /usr/local/bin/fd \
    && rm -rf /var/lib/apt/lists/* \
    && pip3 install --break-system-packages --no-cache-dir requests httpx playwright

ARG PLAYWRIGHT_DOWNLOAD_HOST
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN if [ -z "${PLAYWRIGHT_DOWNLOAD_HOST:-}" ]; then unset PLAYWRIGHT_DOWNLOAD_HOST; fi \
    && python3 -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) sha=fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5 ;; \
      arm64) sha=6ae920d09d5202762fca21967a460c6fb88135bdfa806bee4d3d2c430dcedeea ;; \
      *) echo "unsupported ffuf architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --connect-timeout 10 --max-time 120 --retry 3 \
      "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${arch}.tar.gz" \
      -o /tmp/ffuf.tar.gz; \
    echo "$sha  /tmp/ffuf.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf; \
    chmod 755 /usr/local/bin/ffuf; \
    mkdir -p /usr/local/share/licenses/ffuf; \
    tar -xzf /tmp/ffuf.tar.gz -C /usr/local/share/licenses/ffuf LICENSE; \
    rm /tmp/ffuf.tar.gz

RUN set -eu; \
    for t in pi node python3 curl rg fd jq nc nmap ffuf openssl playwright file readelf strings xz zstd cpio unsquashfs 7z; do command -v "$t" >/dev/null; done; \
    ffuf -V | grep -F "${FFUF_VERSION}"; \
    playwright --version >/dev/null; \
    python3 -c 'import playwright.sync_api as s; p=s.sync_playwright().start(); b=p.chromium.launch(); b.close(); p.stop()'

WORKDIR /workspace
