#!/bin/bash
# Floor-retry helper for variant-autostage.sh (sourced; expects log, run_step,
# run_full_installer_step and ROOT from the caller).
#
# The Go full-installer stage computes its own disk requirement (floor + 2x package) and
# persists it in the blocked marker. The retention pre-step only knows the base floor, so with
# free space between the two neither step acted and demanded builds stayed unstaged. The marker
# is the single source of truth for the requirement; this never re-derives the formula.

# full_installer_floor_required <started_unix> <base_floor_gb>
# Prints "<floor_gb> <free_gb>" only when a marker written at/after started_unix lists
# disk-floor with floor_gb above the base floor; prints nothing otherwise (absent, stale,
# unparsable, or no larger requirement).
full_installer_floor_required() {
  local marker="$ROOT/work/variant-full-installer-stage-blocked-macos.json"
  [ -f "$marker" ] || return 0
  python3 -c '
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
    started, base = int(sys.argv[2]), int(sys.argv[3])
    floor = int(doc.get("floor_gb") or 0)
    if int(doc.get("generated_unix") or 0) >= started and "disk-floor" in (doc.get("reasons") or []) and floor > base:
        print(floor, int(doc.get("free_gb") or 0))
except (OSError, ValueError, TypeError):
    pass' "$marker" "$1" "$2" 2>/dev/null || true
}

# full_installer_floor_retry <started_unix> <base_floor_gb> <first_rc>
# Returns first_rc untouched when no retry is needed; otherwise re-runs retention at the
# required floor and the stage once, and returns the retry stage's result.
full_installer_floor_retry() {
  local started="$1" base="$2" first_rc="$3" need floor free rc=0
  need="$(full_installer_floor_required "$started" "$base")"
  [ -n "$need" ] || return "$first_rc"
  floor="${need% *}"
  free="${need#* }"
  log "FULL_INSTALLER_FLOOR_RETRY: required=${floor}GB free=${free}GB base_floor=${base}GB"
  run_step "macos-cache-retention-full-installer-floor" python3 "$ROOT/scripts/variant-cache-maintenance.py" \
    --retain --platforms macos --pressure-prune-gb "$floor" || rc=1
  run_full_installer_step "macos-full-installer-stage-retry" "$ROOT/bin/appleworm-mem" variant-full-installer-stage --platform macos || rc=1
  return "$rc"
}
