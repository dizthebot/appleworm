#!/bin/bash
# Regression: delete_stale_managed_bases must keep an unselected managed base whose
# build has typed lab-base-absent demand (the 2026-10-09 26A5388g cve-victim loss),
# still reap undemanded drift, and delete nothing when the demand oracle fails.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root/work" "$TMP/root/logs" "$TMP/root/scripts" "$TMP/bin"
cp "$ROOT/scripts/bounded-command.sh" "$TMP/root/scripts/bounded-command.sh"
cp "$ROOT/scripts/packer-stall-guard.sh" "$TMP/root/scripts/packer-stall-guard.sh"
chmod +x "$TMP/root/scripts/bounded-command.sh"
awk '/^acquire_run_lock \|\| exit/ { exit } { print }' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/refresh-functions.sh"
cat >"$TMP/bin/tart" <<'STUB'
#!/bin/bash
set -euo pipefail
if [ "${1:-}" = "list" ]; then
  printf '[{"Name":"macos-27.0.1-26a434-sipon"},{"Name":"macos-27.0.1-26a434-sipoff"},{"Name":"macos-27.0-26a5388g-sipon"},{"Name":"macos-26.5-25f71-sipoff"},{"Name":"macos-27.2-26b5101f-sipon"},{"Name":"appleworm-vm-1234"}]\n'
  exit 0
fi
printf '%s\n' "$*" >>"$APPLEWORM_TEST_TART_CALLS"
STUB
chmod +x "$TMP/bin/tart"
cat >"$TMP/bin/appleworm-mem" <<'STUB'
#!/bin/bash
if [ "${APPLEWORM_TEST_DEMAND_FAIL:-0}" = 1 ]; then exit 3; fi
printf '26A5388g sip=any leads=4 rows=5 typed=true\nUNTYPED sip=any leads=3 rows=3 typed=false\n'
STUB
chmod +x "$TMP/bin/appleworm-mem"

run_case() {
  fail="$1"; expected="$2"; calls="$TMP/case-$fail.calls"
  : >"$calls"
  (
    export PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
    export APPLEWORM_TART_LOCK_ROOT="$TMP/locks" APPLEWORM_TEST_TART_CALLS="$calls" APPLEWORM_TEST_DEMAND_FAIL="$fail"
    set --
    source "$TMP/refresh-functions.sh"
    TART="$TMP/bin/tart"
    delete_stale_managed_bases macos-27.0.1-26a434-sipon macos-27.0.1-26a434-sipoff macos-27.2-26b5101f-sipon
    trap - EXIT INT TERM
  )
  actual="$(cat "$calls")"
  [ "$actual" = "$expected" ] || { echo "demand_fail=$fail expected '$expected' got '$actual'" >&2; exit 1; }
}

# Demanded 26A5388g kept; undemanded stale 25F71 still reaped; selected/protected/clone untouched.
run_case 0 $'stop macos-26.5-25f71-sipoff\ndelete macos-26.5-25f71-sipoff'
grep -q 'KEEP_DEMANDED_STALE_MANAGED: macos-27.0-26a5388g-sipon build=26a5388g' "$TMP/root/logs/tart-base-refresh.log" || {
  echo "missing KEEP_DEMANDED_STALE_MANAGED oracle line" >&2; exit 1; }
# Demand oracle failure: fail closed, delete nothing.
run_case 1 ""
grep -q 'SKIP_DELETE_STALE_MANAGED: base-demand oracle failed' "$TMP/root/logs/tart-base-refresh.log" || {
  echo "missing fail-closed oracle line" >&2; exit 1; }
echo "test-tart-base-refresh-demand-guard: PASS"
