#!/usr/bin/env bash
# 构建本地 DAST worker 镜像（node22 + pi CLI + Web 工具）。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

docker build -f container/base/Dockerfile -t worker-base:local .
docker build --build-arg WORKER_BASE_IMAGE=worker-base:local \
  -f container/dast/Dockerfile -t dast-worker:local "$@" .
docker image inspect dast-worker:local --format 'built {{.RepoTags}} {{.Size}}'
