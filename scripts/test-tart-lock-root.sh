#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
HELPER="$ROOT/scripts/tart-lock-root.sh"
OWNER_USER="${APPLEWORM_OWNER_USER:-$(id -un)}"
OWNER_UID="$(id -u "$OWNER_USER")"
TMP="$(mktemp -d /tmp/appleworm-tart-lock-root-test.XXXXXX)"
LOCKROOT="$TMP/appleworm-tart-$OWNER_UID"

cleanup() {
  sudo -n rm -rf "$TMP"
}
trap cleanup EXIT

# Reproduce the watchdog failure: a root-created 0755 parent blocks the owner.
sudo -n mkdir "$LOCKROOT"
if sudo -n -u "$OWNER_USER" mkdir "$LOCKROOT/before" 2>/dev/null; then
  echo "FAIL: root-owned lock root unexpectedly allowed owner mkdir" >&2
  exit 1
fi

sudo -n "$HELPER" "$LOCKROOT" "$OWNER_USER"

actual_uid="$(stat -f '%u' "$LOCKROOT")"
actual_mode="$(stat -f '%Lp' "$LOCKROOT")"
if [ "$actual_uid" != "$OWNER_UID" ]; then
  echo "FAIL: lock root uid=$actual_uid expected=$OWNER_UID" >&2
  exit 1
fi
if [ "$actual_mode" != "700" ]; then
  echo "FAIL: lock root mode=$actual_mode expected=700" >&2
  exit 1
fi

# Neighboring valid behavior: the owner can acquire/release the shared lock,
# while a second acquisition remains excluded.
sudo -n -u "$OWNER_USER" mkdir "$LOCKROOT/appleworm-tart-store.lock.d"
if sudo -n -u "$OWNER_USER" mkdir "$LOCKROOT/appleworm-tart-store.lock.d" 2>/dev/null; then
  echo "FAIL: duplicate lock acquisition unexpectedly succeeded" >&2
  exit 1
fi
sudo -n -u "$OWNER_USER" rmdir "$LOCKROOT/appleworm-tart-store.lock.d"
sudo -n -u "$OWNER_USER" mkdir "$LOCKROOT/appleworm-tart-store.lock.d"

echo "PASS: Tart lock root ownership and mutual exclusion"
