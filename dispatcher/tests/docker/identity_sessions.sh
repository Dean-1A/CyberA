#!/bin/sh
# IMAGE must name an existing local DAST Worker.
# BROWSER_NODE_MODULES may point to an npm ci installation of the candidate lockfile.
# IDENTITY_FIXTURE selects the fixture (identity-fixture.mjs or identity-parallel-fixture.mjs).
set -eu
test "$#" -eq 0
: "${IMAGE:?Set IMAGE to an existing local DAST Worker image}"
source_dir=$(cd "$(dirname "$0")/../../deploy/local_data/browser" && pwd)
exec docker run --pull=never --rm --init --user kali --network=none \
  --cap-drop=ALL --security-opt=no-new-privileges --read-only --shm-size=512m \
  --tmpfs /tmp:rw,nosuid,size=1g -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/.cache \
  -e XDG_CONFIG_HOME=/tmp/.config -e CYBER_AGENT_BROWSER_FIXTURE=1 -e NODE_EXTRA_CA_CERTS= \
  -e BROWSER_NODE_MODULES="${BROWSER_NODE_MODULES:+1}" \
  -e IDENTITY_FIXTURE="${IDENTITY_FIXTURE:-identity-fixture.mjs}" \
  --mount "type=bind,src=${BROWSER_NODE_MODULES:-$source_dir},dst=/mnt/dependencies/node_modules,readonly" \
  --mount "type=bind,src=$source_dir,dst=/mnt/fixture,readonly" --entrypoint sh "$IMAGE" -ec '
    mkdir -m 700 /tmp/candidate
    cd /tmp/candidate
    source_dir=/mnt/fixture
    cp "$source_dir"/*.mjs .
    cp "$source_dir"/package.json .
    case "$IDENTITY_FIXTURE" in identity-fixture.mjs|identity-parallel-fixture.mjs) ;; *) exit 64 ;; esac
    if [ -n "$BROWSER_NODE_MODULES" ]; then
      ln -s /mnt/dependencies/node_modules node_modules
    else
      ln -s /opt/cyberagent-browser/node_modules node_modules
    fi
    exec node "$IDENTITY_FIXTURE" "$@"
  ' fixture "$@"
