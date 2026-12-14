#!/bin/bash
# Hermetic test: autostage retries retention + the full-installer stage once at the floor the
# stage itself persisted, and ignores stale/irrelevant markers. Tests the sourced helper
# directly (whole-script autostage runs for hours), plus a wiring check on the real script.
set -u
SRC="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# Wiring: the real autostage must source the helper and feed it the base floor.
grep -q 'variant-autostage-floor-lib.sh' "$SRC/scripts/variant-autostage.sh" || fail "autostage does not source floor lib"
grep -q 'full_installer_floor_retry "\$full_installer_started" "\$FULL_INSTALLER_MIN_FREE_GB"' "$SRC/scripts/variant-autostage.sh" || fail "autostage does not call floor retry"
bash -n "$SRC/scripts/variant-autostage.sh" || fail "autostage syntax"

LIB="$SRC/scripts/variant-autostage-floor-lib.sh"
[ -f "$LIB" ] || fail "floor lib missing"

ROOT="$TMP"; export ROOT
mkdir -p "$ROOT/work" "$ROOT/bin" "$ROOT/scripts"
MARKER="$ROOT/work/variant-full-installer-stage-blocked-macos.json"
CALLS="$TMP/calls"
log() { echo "$*" >> "$TMP/log"; }
run_step() { local n="$1"; shift; echo "STEP $n :: $*" >> "$CALLS"; "$@"; }
run_full_installer_step() { run_step "$@"; }
. "$LIB" 2>/dev/null || fail "cannot source lib"

# Stubs: retention records args; stage writes a fresh disk-floor marker on call 1, clears on call 2.
cat > "$ROOT/scripts/variant-cache-maintenance.py" <<'PY'
import sys
print("retention", " ".join(sys.argv[1:]))
PY
cat > "$ROOT/bin/appleworm-mem" <<'SH'
#!/bin/bash
n="$(cat "$ROOT/work/stage.count" 2>/dev/null || echo 0)"; n=$((n+1)); echo "$n" > "$ROOT/work/stage.count"
M="$ROOT/work/variant-full-installer-stage-blocked-macos.json"
if [ "$n" -eq 1 ] || [ "${STAGE_ALWAYS_BLOCK:-0}" = 1 ]; then
  printf '{"generated_unix": %s, "reasons": ["disk-floor"], "floor_gb": 86, "free_gb": 73}\n' "$(date +%s)" > "$M"
  exit 1
fi
rm -f "$M"; exit 0
SH
chmod +x "$ROOT/bin/appleworm-mem"
reset() { rm -f "$CALLS" "$MARKER" "$ROOT/work/stage.count"; }
count() { grep -c "$1" "$CALLS" 2>/dev/null || true; }

# Case 1: fresh disk-floor marker (86 > base 50) -> retention at 86 + one stage retry, success.
reset
started="$(date +%s)"
"$ROOT/bin/appleworm-mem" variant-full-installer-stage; first=$?
full_installer_floor_retry "$started" 50 "$first"; rc=$?
[ "$rc" = 0 ] || fail "case1 expected rc 0 got $rc"
grep -q -- '--pressure-prune-gb 86' "$CALLS" || fail "case1 retention not re-run at 86GB"
[ "$(count 'macos-full-installer-stage-retry')" = 1 ] || fail "case1 stage retry count"
[ "$(cat "$ROOT/work/stage.count")" = 2 ] || fail "case1 stage should have run twice"
grep -q 'FULL_INSTALLER_FLOOR_RETRY: required=86GB free=73GB' "$TMP/log" || fail "case1 typed log line missing"
echo "ok: case1 fresh marker triggers retention@86 + stage retry"

# Case 2: STALE marker (older than step start) -> no retry, first rc preserved.
reset
printf '{"generated_unix": 1000, "reasons": ["disk-floor"], "floor_gb": 86, "free_gb": 73}\n' > "$MARKER"
full_installer_floor_retry "$(date +%s)" 50 1; rc=$?
[ "$rc" = 1 ] || fail "case2 expected first rc 1 preserved got $rc"
[ ! -s "$CALLS" ] || fail "case2 stale marker must not trigger any step"
echo "ok: case2 stale marker ignored"

# Case 3: fresh marker without disk-floor reason, or floor <= base -> no retry.
reset
printf '{"generated_unix": %s, "reasons": ["ram-floor"], "floor_gb": 86, "free_gb": 73}\n' "$(date +%s)" > "$MARKER"
full_installer_floor_retry 0 50 1 || true
[ ! -s "$CALLS" ] || fail "case3a non-disk-floor reason must not retry"
printf '{"generated_unix": %s, "reasons": ["disk-floor"], "floor_gb": 50, "free_gb": 40}\n' "$(date +%s)" > "$MARKER"
full_installer_floor_retry 0 50 1 || true
[ ! -s "$CALLS" ] || fail "case3b floor not above base must not retry"
echo "ok: case3 non-disk-floor / not-above-base ignored"

# Case 4: still blocked after the retry -> reported (rc 1), retry happens exactly once.
reset
export STAGE_ALWAYS_BLOCK=1
started="$(date +%s)"
"$ROOT/bin/appleworm-mem" variant-full-installer-stage; first=$?
full_installer_floor_retry "$started" 50 "$first"; rc=$?
unset STAGE_ALWAYS_BLOCK
[ "$rc" = 1 ] || fail "case4 still-blocked retry must report rc 1 got $rc"
[ "$(cat "$ROOT/work/stage.count")" = 2 ] || fail "case4 stage must run exactly twice"
echo "ok: case4 still-blocked retry reported once"

# Case 5: absent / corrupt marker -> no retry.
reset
full_installer_floor_retry 0 50 0 || fail "case5 absent marker should return first rc 0"
echo 'not json' > "$MARKER"
full_installer_floor_retry 0 50 0 || fail "case5 corrupt marker should return first rc 0"
[ ! -s "$CALLS" ] || fail "case5 no steps expected"
echo "ok: case5 absent/corrupt marker ignored"
echo "PASS: variant-autostage floor retry"
