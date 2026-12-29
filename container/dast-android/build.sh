#!/usr/bin/env bash
# 构建 dast-android worker release 镜像（展开版，平台增量 release 模式）。
#
# 产物：cyberagent-dast-android-worker:release-<UTC ts>，并把本次 Dockerfile 与上下文清单
# 归档到 .local-deployment/build/<ts>/worker-android/，与平台 release 布局一致。
# 构建后需将 dispatcher.yaml 中 dast-android-v1 的 image 更新为产出 tag 并重启 dispatcher。
#
# 前置：
#   $ANDROID_STAGE_DIR （默认 /tmp/android-sdk-stage）：stage-sdk.sh 产出的 SDK staging
#     （emulator/ platform-tools/ licenses/ system-images/android-35/google_apis/）
#   avd/ 目录（仓库内，随镜像演进提交）
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/container/dast-android"
STAGE="${ANDROID_STAGE_DIR:-/tmp/android-sdk-stage}"
TS="$(date -u +%Y%m%d-%H%M%S)"
TAG="${DAST_ANDROID_TAG:-cyberagent-dast-android-worker:release-$TS}"
BASE="${DAST_ANDROID_BASE:-cyberagent-dast-worker:release-20261112-224519}"
ARCHIVE="$ROOT/.local-deployment/build/android-$TS/worker-android"
CTX="/tmp/android-dast-ctx-$TS"

test -d "$STAGE/emulator" && test -d "$STAGE/platform-tools" \
  && test -f "$STAGE/system-images/android-35/google_apis/x86_64/system.img" || {
  echo "missing staged SDK under $STAGE (run stage-sdk.sh first)" >&2; exit 1; }

rm -rf "$CTX"; mkdir -p "$CTX/sdk/system-images/android-35" "$CTX/avd/pi_android.avd"
cp -a "$STAGE/emulator" "$STAGE/platform-tools" "$CTX/sdk/"
cp -a "$STAGE/licenses" "$CTX/sdk/" 2>/dev/null || true
cp -a "$STAGE/system-images/android-35/google_apis" "$CTX/sdk/system-images/android-35/"
cp "$HERE/Dockerfile" "$CTX/"
cp "$HERE/avd/pi_android.ini" "$CTX/avd/"
cp "$HERE/avd/pi_android.avd/config.ini" "$CTX/avd/pi_android.avd/config.ini"

docker build --build-arg DAST_WORKER_IMAGE="$BASE" -t "$TAG" "$CTX"

mkdir -p "$ARCHIVE"
cp "$HERE/Dockerfile" "$ARCHIVE/Dockerfile"
printf 'image: %s\nbase: %s\nbuilt_at(UTC): %s\ncontext:\n  sdk: from %s (emulator, platform-tools, licenses, system-images/android-35/google_apis)\n  avd: repo container/dast-android/avd\n' \
  "$TAG" "$BASE" "$TS" "$STAGE" > "$ARCHIVE/build-context.txt"
docker image inspect "$TAG" --format 'built {{.RepoTags}} {{.Size}}'
echo "archived: $ARCHIVE"
echo "next: update dispatcher.yaml dast-android-v1 image -> $TAG"
