#!/usr/bin/env bash
set -uo pipefail
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy docker run --rm --entrypoint bash -v /tmp/android-sdk-stage:/sdk -w /sdk cyberagent-dast-worker:release-20261112-224519 -exc 'unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy; 
apt-get -o Acquire::Retries=5 update -qq >/dev/null
apt-get -o Acquire::Retries=5 install -y -qq openjdk-17-jre-headless unzip >/dev/null
mkdir -p /sdk/cmdline-tools
curl -fsSL --retry 5 --retry-all-errors https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -o /tmp/clt.zip
unzip -q /tmp/clt.zip -d /tmp/clt && mv /tmp/clt/cmdline-tools /sdk/cmdline-tools/latest
export PATH=/sdk/cmdline-tools/latest/bin:$PATH ANDROID_HOME=/sdk
yes | sdkmanager --licenses >/dev/null || true
for i in 1 2 3 4 5 6 8 10; do
  echo "=== sdkmanager attempt $i ==="
  sdkmanager "platform-tools" "emulator" "system-images;android-35;google_apis;x86_64" && { echo SDK_OK; exit 0; }
  sleep 15
done
exit 1
'
