#!/bin/bash
# Regression: base refresh defers while a live verify-vm waiter marker exists, ignores
# and reaps stale markers, and proceeds when no waiter dir exists.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
log() { :; }
LOCKROOT="$TMP/locks"
awk '/^defer_for_verify_vm_waiter\(\)/ {p=1} p {print} p && /^}/ {exit}' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/fn.sh"
[ -s "$TMP/fn.sh" ] || { echo "FAIL: function missing"; exit 1; }
source "$TMP/fn.sh"
defer_for_verify_vm_waiter || { echo "FAIL: no dir must proceed"; exit 1; }
mkdir -p "$LOCKROOT/appleworm-verify-vm-waiters"
echo 999999 >"$LOCKROOT/appleworm-verify-vm-waiters/stale.waiting"
defer_for_verify_vm_waiter || { echo "FAIL: stale marker must proceed"; exit 1; }
[ ! -e "$LOCKROOT/appleworm-verify-vm-waiters/stale.waiting" ] || { echo "FAIL: stale not reaped"; exit 1; }
sleep 30 & live=$!
echo "$live" >"$LOCKROOT/appleworm-verify-vm-waiters/live.waiting"
rc=0; defer_for_verify_vm_waiter || rc=$?
kill $live 2>/dev/null || true
[ "$rc" = 75 ] || { echo "FAIL: live waiter must defer (rc=$rc)"; exit 1; }
echo PASS
