#!/bin/bash
# The watchdog derives the Tart fleet cap from the Go binary, failing closed to 1.
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SCRIPT="$HERE/tart-vm-health-watchdog.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
ROOT="$TMP"
eval "$(sed -n '/^tart_max_concurrent()/,/^}/p' "$SCRIPT")"
eval "$(sed -n '/^tart_fleet_has_capacity()/,/^}/p' "$SCRIPT")"
run_as_owner() { "$@"; }
tart() { echo '[{"Name":"a","State":"running"}]'; }
mkstub() { printf '#!/bin/sh\n%s\n' "$1" > "$TMP/mem"; chmod +x "$TMP/mem"; MEM="$TMP/mem"; }

mkstub 'echo 2'; [ "$(tart_max_concurrent)" = 2 ] || { echo "FAIL: cap 2"; exit 1; }
mkstub 'exit 1'; [ "$(tart_max_concurrent 2>/dev/null)" = 1 ] || { echo "FAIL: failure must fail closed to 1"; exit 1; }
mkstub 'echo garbage'; [ "$(tart_max_concurrent 2>/dev/null)" = 1 ] || { echo "FAIL: garbage must fail closed to 1"; exit 1; }
mkstub 'exit 1'; tart_max_concurrent 2>&1 >/dev/null | grep -q WARN || { echo "FAIL: WARN expected"; exit 1; }
# one VM running: capacity at cap 2, none at cap 1
mkstub 'echo 2'; tart_fleet_has_capacity || { echo "FAIL: capacity expected at cap 2"; exit 1; }
mkstub 'echo 1'; if tart_fleet_has_capacity; then echo "FAIL: no capacity at cap 1"; exit 1; fi
grep -q 'APPLEWORM_VERIFY_VM_MAX_CONCURRENT:-1' "$SCRIPT" && { echo "FAIL: hard-coded default remains"; exit 1; }
echo "test-tart-vm-health-watchdog-cap: ok"
