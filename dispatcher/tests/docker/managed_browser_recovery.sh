#!/bin/sh
# IMAGE must name an existing local DAST Worker.
# BROWSER_NODE_MODULES may point to an npm ci installation of the candidate lockfile.
# Add --baseline to verify the pre-fix behavior using the modules baked into IMAGE.
set -eu
case "$#:${1:-}" in
  0:|1:--baseline) ;;
  *) echo "Usage: IMAGE=<local-worker> $0 [--baseline]" >&2; exit 2 ;;
esac
: "${IMAGE:?Set IMAGE to an existing local DAST Worker image}"
source_dir=$(cd "$(dirname "$0")/../../deploy/local_data/browser" && pwd)
exec docker run --pull=never --rm --init --user kali --network=none \
  --cap-drop=ALL --security-opt=no-new-privileges --read-only --shm-size=512m \
  --tmpfs /tmp:rw,nosuid,size=1g -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/.cache \
  -e XDG_CONFIG_HOME=/tmp/.config -e CYBER_AGENT_BROWSER_FIXTURE=1 -e NODE_EXTRA_CA_CERTS= \
  -e BROWSER_NODE_MODULES="${BROWSER_NODE_MODULES:+1}" \
  --mount "type=bind,src=${BROWSER_NODE_MODULES:-$source_dir},dst=/mnt/dependencies/node_modules,readonly" \
  --mount "type=bind,src=$source_dir,dst=/mnt/fixture,readonly" --entrypoint sh "$IMAGE" -ec '
    mkdir -m 700 /tmp/candidate
    cd /tmp/candidate
    source_dir=/mnt/fixture
    if [ "${1:-}" = --baseline ]; then source_dir=/opt/cyberagent-browser; fi
    cp "$source_dir"/*.mjs .
    cp "$source_dir"/package.json .
    cp /mnt/fixture/managed-recovery-fixture.mjs .
    if [ "${1:-}" != --baseline ] && [ -n "$BROWSER_NODE_MODULES" ]; then
      ln -s /mnt/dependencies/node_modules node_modules
    else
      ln -s /opt/cyberagent-browser/node_modules node_modules
    fi
    exec node managed-recovery-fixture.mjs "$@"
  ' fixture "$@"
