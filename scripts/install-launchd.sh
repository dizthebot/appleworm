#!/bin/zsh
# Render APPLEWORM launchd plists for a target install root.
#
# Usage:
#   scripts/install-launchd.sh                # render to /tmp/appleworm-launchd with current repo root
#   scripts/install-launchd.sh /path/to/root  # render for that install root
#   scripts/install-launchd.sh /path/to/root /path/to/output-dir
#
# The checked-in plists intentionally keep a stable default path. This helper
# rewrites the install-time paths for a chosen root so deploys and canaries do
# not depend on a single checkout location.

set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET_ROOT="${1:-${APPLEWORM_ROOT:-$REPO_ROOT}}"
OUT_DIR="${2:-/tmp/appleworm-launchd}"
OWNER_USER="${APPLEWORM_OWNER_USER:-$(id -un)}"
if [[ ! "$OWNER_USER" =~ '^[A-Za-z0-9._-]+$' ]]; then
  echo "install-launchd: invalid APPLEWORM_OWNER_USER: $OWNER_USER" >&2
  exit 64
fi
OWNER_HOME="$(dscl . -read "/Users/$OWNER_USER" NFSHomeDirectory 2>/dev/null | awk 'NR == 1 { print $2 }')"
if [[ -z "$OWNER_HOME" ]] && command -v dscacheutil >/dev/null 2>&1; then
  OWNER_HOME="$(dscacheutil -q user -a name "$OWNER_USER" 2>/dev/null | awk '/^dir: / { print $2; exit }')"
fi
if [[ -z "$OWNER_HOME" || "$OWNER_HOME" != /* || ! -d "$OWNER_HOME" ]]; then
  echo "install-launchd: cannot resolve an existing home for owner $OWNER_USER" >&2
  exit 66
fi
SOURCE_ROOTS=(
  "/Users/example/appleworm"
  "/Users/user/appleworm"
  "$REPO_ROOT"
)
SOURCE_HOMES=(
  "/Users/example"
  "/Users/user"
)
TARGET_ROOT_TOKEN="__APPLEWORM_RENDERED_TARGET_ROOT__"

mkdir -p "$OUT_DIR"

FILES=(
  "com.appleworm.host-reaper.plist"
  "com.appleworm.hunt.plist"
  "com.appleworm.headroom.plist"
  "com.appleworm.headroom-k3.plist"
  "com.appleworm.iogpu-wired-limit.plist"
  "com.appleworm.jackalope.plist"
  "com.appleworm.mlx-ondemand.plist"
  "com.appleworm.overseer.plist"
  "com.appleworm.pcc-vre-asset-refresh.plist"
  "com.appleworm.tart-base-refresh.plist"
  "com.appleworm.tart-vm-health-watchdog.plist"
  "com.appleworm.operator-review.plist"
  "com.appleworm.selfaudit.plist"
  "com.appleworm.variant-refresh.plist"
  "com.appleworm.fuzz-slo.plist"
  "com.appleworm.fuzzilli.plist"
  "com.appleworm.wedge-watchdog.plist"
  "com.appleworm.admission-watch.plist"
  "com.appleworm.agentd.plist"
  "com.appleworm.host-autoupdate.plist"
  "com.appleworm.hunt-events-rotate.plist"
)

for f in "${FILES[@]}"; do
  src="$REPO_ROOT/scripts/$f"
  dst="$OUT_DIR/$f"
  cp "$src" "$dst"
  for source_root in "${SOURCE_ROOTS[@]}"; do
    SOURCE_ROOT="$source_root" TARGET_ROOT_TOKEN="$TARGET_ROOT_TOKEN" \
      perl -0pi -e 's/\Q$ENV{SOURCE_ROOT}\E/$ENV{TARGET_ROOT_TOKEN}/g' "$dst"
  done
  for source_home in "${SOURCE_HOMES[@]}"; do
    SOURCE_HOME="$source_home" OWNER_HOME="$OWNER_HOME" \
      perl -0pi -e 's/\Q$ENV{SOURCE_HOME}\E/$ENV{OWNER_HOME}/g' "$dst"
  done
  OWNER_USER="$OWNER_USER" perl -0pi -e \
    's{(<key>UserName</key>\s*<string>)(?:user|example)(</string>)}{$1$ENV{OWNER_USER}$2}g' "$dst"
  TARGET_ROOT_TOKEN="$TARGET_ROOT_TOKEN" TARGET_ROOT="$TARGET_ROOT" \
    perl -0pi -e 's/\Q$ENV{TARGET_ROOT_TOKEN}\E/$ENV{TARGET_ROOT}/g' "$dst"
  if grep -Eq '/Users/(example|user)(/|<)|<key>UserName</key>[[:space:]]*<string>(example|user)</string>' "$dst"; then
    echo "install-launchd: template identity remains in rendered plist: $f" >&2
    exit 65
  fi
done

echo "$OUT_DIR"
