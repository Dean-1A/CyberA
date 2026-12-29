#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
cd "$REPO_ROOT/web"
build() {
  npm run build
  mkdir -p dist/licenses
  while IFS= read -r file; do
    printf '\n--- %s ---\n' "$file"
    head -c 100000 "$file"
    printf '\n'
  done < <(find node_modules -type f -iname 'license*' | sort) > dist/licenses/THIRD_PARTY_LICENSES.txt
}
case "${1:-}" in
  install) npm install ;;
  ci) npm ci ;;
  dev) exec npm run dev -- --host 127.0.0.1 ;;
  build) build ;;
  format)
    shift
    if [ "$#" -gt 0 ]; then
      ./node_modules/.bin/prettier --write "$@"
    else
      npm run format
    fi
    ;;
  test) npm run test ;;
  browser|browser-only) shift; exec npm run test:browser -- "$@" ;;
  approvals-live)
    export PW_LIVE_BASE_URL="${2:?local test server URL required}"
    export PW_LIVE_PROJECT_ID="${3:?test project ID required}"
    export PW_LIVE_SCREENSHOT="${4:-}"
    exec npm run test:browser -- --project=live-approvals
    ;;
  check) exec npm run check ;;
  *) echo "Usage: $0 install|ci|dev|build|format|test|browser|browser-only|approvals-live|check"; exit 2 ;;
esac
