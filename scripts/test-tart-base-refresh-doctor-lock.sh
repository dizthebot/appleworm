#!/bin/bash
# Regression: the post-refresh doctor must wait for the doctor lock, a run that only found the lock
# held (exit 75, EX_TEMPFAIL) must not abort an already-verified refresh, and a real doctor failure must.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
LOGMSGS="$TMP/log"; log() { printf '%s\n' "$*" >>"$LOGMSGS"; }
LOG="$TMP/refresh.log"
awk '/^post_refresh_doctor\(\)/ {p=1} p {print} p && /^}/ {exit}' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/fn.sh"
[ -s "$TMP/fn.sh" ] || { echo "FAIL: post_refresh_doctor missing"; exit 1; }
source "$TMP/fn.sh"
MEM="$TMP/mem"
mk() { printf '#!/bin/bash\necho "$*" >>"%s/args"\nexit %s\n' "$TMP" "$1" >"$MEM"; chmod +x "$MEM"; }
mk 0; post_refresh_doctor || { echo "FAIL: doctor ok must pass"; exit 1; }
grep -q -- "-wait-lock" "$TMP/args" || { echo "FAIL: doctor must wait for the lock"; exit 1; }
mk 75; post_refresh_doctor || { echo "FAIL: lock-held skip must not abort the refresh"; exit 1; }
grep -q DOCTOR_SKIPPED "$LOGMSGS" || { echo "FAIL: lock skip must log DOCTOR_SKIPPED"; exit 1; }
mk 1; rc=0; post_refresh_doctor || rc=$?
[ "$rc" = 1 ] || { echo "FAIL: real doctor failure must abort (rc=$rc)"; exit 1; }
echo PASS
