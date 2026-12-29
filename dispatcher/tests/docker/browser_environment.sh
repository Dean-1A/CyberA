#!/bin/sh
# Candidate IMAGE must already contain the pinned host-target SDK fixes.
set -eu
test "$#" -eq 0
: "${IMAGE:?Set IMAGE to a local candidate DAST Worker image}"
source_dir=$(cd "$(dirname "$0")/../../deploy/local_data/browser" && pwd)
exec docker run --pull=never --rm --init --user kali --network=none \
  --cap-drop=ALL --security-opt=no-new-privileges --read-only --shm-size=512m \
  --tmpfs /tmp:rw,nosuid,size=1g -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/.cache \
  -e XDG_CONFIG_HOME=/tmp/.config -e CYBER_AGENT_BROWSER_FIXTURE=1 -e NODE_EXTRA_CA_CERTS= \
  --mount "type=bind,src=$source_dir,dst=/mnt/fixture,readonly" --entrypoint sh "$IMAGE" -ec '
    mkdir -m 700 /tmp/candidate
    cp /mnt/fixture/*.mjs /mnt/fixture/package.json /tmp/candidate/
    ln -s /opt/cyberagent-browser/node_modules /tmp/candidate/node_modules
    cd /tmp/candidate
    timeout 90s node environment-fixture.mjs
    CYBER_AGENT_BROWSER_LAUNCH_MODE=desktop timeout 90s node environment-fixture.mjs
  '
