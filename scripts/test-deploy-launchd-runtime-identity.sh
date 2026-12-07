#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-launchd-identity.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

owner_user="$(id -un)"
owner_home="$(dscl . -read "/Users/$owner_user" NFSHomeDirectory | awk 'NR == 1 { print $2 }')"
target_root="$TMP/runtime-root"
stage="$TMP/stage"

APPLEWORM_OWNER_USER="$owner_user" "$ROOT/scripts/install-launchd.sh" "$target_root" "$stage" >/dev/null

for plist in "$stage"/*.plist; do
  plutil -lint "$plist" >/dev/null
  if grep -Eq '/Users/(example|user)(/|<)|<key>UserName</key>[[:space:]]*<string>(example|user)</string>' "$plist"; then
    echo "FAIL: rendered plist retains template identity: $plist" >&2
    exit 1
  fi
  if /usr/libexec/PlistBuddy -c 'Print :UserName' "$plist" >/dev/null 2>&1; then
    rendered_user="$(/usr/libexec/PlistBuddy -c 'Print :UserName' "$plist")"
    [[ "$rendered_user" == "$owner_user" ]] || {
      echo "FAIL: $plist UserName=$rendered_user expected=$owner_user" >&2
      exit 1
    }
  fi
done

tart="$stage/com.appleworm.tart-base-refresh.plist"
grep -Fq "<string>$target_root/bin/appleworm-mem</string>" "$tart"
grep -Fq "<key>HOME</key><string>$owner_home</string>" "$tart"
grep -Fq "<key>PATH</key><string>$owner_home/.local/bin:" "$tart"

echo "PASS scripts/test-deploy-launchd-runtime-identity.sh"
