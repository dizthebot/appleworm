#!/bin/bash
# Paired adversarial coverage for the PRECONDITION contract in
# scripts/tart-base-refresh.sh.
#
# RED case: a precondition deferral (host free disk under the floor) must publish a typed
# blocker naming the LIVE gate and must NOT consume the 6h retry cooldown. Before this, the
# disk gate stamped $LAST and then `exit 0` with no blocker at all, so every later cycle
# logged "cooldown active ... no-op" while doctor_tart.go and pipeline-metrics.mjs kept
# reporting a stale registry-verify blocker. Disk was never named anywhere in the control
# plane, and 101 sip-on-tart / verify-vm-tart queue rows stayed blocked on an invisible cause.
#
# Opposite-edge cases: the deferral must PRESERVE the remembered-bad registry source so the
# loop does not re-attempt a proven-bad ~40min pull; suppression must stay build-bounded and
# source-specific; the cooldown must still be stamped before the expensive provisioning work
# so a healthy run cannot re-enter every minute; and the missing-IPSW abort must be typed too.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAIL=0

mkdir -p "$TMP/root/work" "$TMP/root/logs"
mkdir -p "$TMP/root/scripts"
cp "$ROOT/scripts/packer-stall-guard.sh" "$TMP/root/scripts/packer-stall-guard.sh"
awk '/^acquire_run_lock \|\| exit/ { exit } { print }' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/refresh-functions.sh"

BLOCKER_FILE="$TMP/root/work/tart-base-refresh.blocker.json"
LAST_FILE="$TMP/root/work/tart-base-refresh.last"

fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok: $*"; }

# defer_precondition exits, so every case runs in a subshell rooted at the fixture tree.
run_defer() {
  CASE_VERSION="$1"; CASE_BUILD="$2"
  set +e
  (
    export APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="/usr/bin/true"
    v="$CASE_VERSION"; b="$CASE_BUILD"
    set --
    source "$TMP/refresh-functions.sh"
    defer_precondition "host-free-disk-below-floor" \
      "free 95GB below disk floor 100GB; cannot build macos-27.0-26a5421a-sipon" \
      "reclaim host disk (orphaned Tart clones, stale IPSW trees)" "$v" "$b" ""
  ) >/dev/null 2>&1
  CASE_RC=$?
  set -e
}

matches_source() {
  MATCH_VERSION="$1"; MATCH_BUILD="$2"; MATCH_SOURCE="$3"
  set +e
  (
    export APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="/usr/bin/true"
    v="$MATCH_VERSION"; b="$MATCH_BUILD"; src="$MATCH_SOURCE"
    set --
    source "$TMP/refresh-functions.sh"
    blocked_registry_source_matches "$v" "$b" "$src"
  ) >/dev/null 2>&1
  MATCH_RC=$?
  set -e
}

# ---------------------------------------------------------------------- RED
rm -f "$BLOCKER_FILE" "$LAST_FILE"
run_defer "27.0" "26A5421a"
[ "$CASE_RC" -eq 0 ] || fail "RED: a precondition deferral must exit 0, got $CASE_RC"

if [ ! -f "$BLOCKER_FILE" ]; then
  fail "RED: precondition deferral wrote no typed blocker; the live gate stays invisible to doctor_tart.go and pipeline-metrics.mjs"
elif python3 - "$BLOCKER_FILE" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
# cmd/appleworm-mem/doctor_tart.go and runner/pipeline-metrics.mjs both require a non-empty class
# plus a host_version/host_build match, and drop the blocker entirely otherwise.
for key in ("class", "reason", "next_action", "host_version", "host_build", "unix"):
    assert d.get(key) not in (None, ""), f"missing {key}: {d}"
assert d["class"] == "host-free-disk-below-floor", d["class"]
assert d["host_version"] == "27.0" and d["host_build"] == "26A5421a", d
assert "95GB" in d["reason"] and "100GB" in d["reason"], d["reason"]
PY
then
  ok "RED: deferral publishes a typed host-free-disk-below-floor blocker in the consumed shape"
else
  fail "RED: blocker payload is not the shape doctor_tart.go and pipeline-metrics.mjs consume"
fi

if [ -f "$LAST_FILE" ]; then
  fail "RED: precondition deferral stamped the cooldown; a zero-work defer must not burn the 6h retry window"
else
  ok "RED: deferral did not consume the cooldown"
fi

# ------------------------------------------- opposite edge 1: provisioning memory preserved
cat >"$BLOCKER_FILE" <<'JSON'
{
  "class": "host-exact-guest-agent-source-verify-failed",
  "reason": "guest agent verify failed",
  "next_action": "descend the ladder",
  "host_version": "27.0",
  "host_build": "26A5421a",
  "exact_ipsw_path": "",
  "registry_source": "ghcr.io/cirruslabs/macos-tahoe-base:latest",
  "unix": 1787647613
}
JSON
rm -f "$LAST_FILE"
run_defer "27.0" "26A5421a"
if python3 - "$BLOCKER_FILE" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["class"] == "host-free-disk-below-floor", d["class"]
assert d.get("blocked_registry_source") == "ghcr.io/cirruslabs/macos-tahoe-base:latest", d
PY
then
  ok "opposite-edge: deferral re-routes the class while preserving the remembered-bad registry source"
else
  fail "opposite-edge: deferral erased provisioning memory; the loop would re-attempt a proven-bad registry source"
fi

matches_source "27.0" "26A5421a" "ghcr.io/cirruslabs/macos-tahoe-base:latest"
[ "$MATCH_RC" -eq 0 ] \
  && ok "opposite-edge: known-bad source is still suppressed after the class was re-routed" \
  || fail "opposite-edge: known-bad registry source is no longer suppressed after a precondition defer"

matches_source "27.0" "26A5421a" "ghcr.io/cirruslabs/macos-tahoe-base:26.6"
[ "$MATCH_RC" -ne 0 ] \
  && ok "opposite-edge: an unrelated registry source is still attempted" \
  || fail "opposite-edge: suppression leaked to an unrelated registry source"

matches_source "27.1" "26B1234a" "ghcr.io/cirruslabs/macos-tahoe-base:latest"
[ "$MATCH_RC" -ne 0 ] \
  && ok "opposite-edge: suppression stays build-bounded" \
  || fail "opposite-edge: suppression leaked across host builds"

# ------------------------------------- opposite edge 2: ordering of the healthy path
#
# Derived, not hardcoded to one gate: enumerate EVERY zero-work deferral call-site in the
# script and require each to sit between the cooldown check and the cooldown stamp, and ahead
# of the multi-GB restore staging. A future gate dropped in below the stamp reproduces exactly
# the deadlock the RED case describes, so the contract has to be checked structurally rather
# than for the one gate that happened to be fixed first.
if python3 - "$ROOT/scripts/tart-base-refresh.sh" <<'PY'
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
cooldown_check = src.index('log "cooldown active:')
stamp = src.index("""printf '%s\\n' "$now" > "$LAST\"""")
staging = src.index("bash scripts/tart-restore-stage.sh --force", stamp)
assert cooldown_check < stamp < staging, (cooldown_check, stamp, staging)

# Deferral helper definitions live at column 0; call-sites are indented inside the gate blocks.
gates = [m.start() for m in re.finditer(r"^[ \t]+defer_precondition(_preserving)?\b", src, re.M)]
assert gates, "no precondition deferral call-site found; the contract has no coverage left"
for g in gates:
    assert cooldown_check < g, f"deferral gate at {g} runs before the cooldown check"
    assert g < stamp, f"deferral gate at {g} runs after the cooldown stamp and burns the retry window"
    assert g < staging, f"deferral gate at {g} runs after the multi-GB restore-IPSW staging"

# ...and no gate may hand-roll the zero-work exit outside those helpers.
helper_start = src.index("defer_precondition() {")
helper_end = src.index('TART="$(command -v tart')
adhoc = [m.start() for m in re.finditer(r'log "DEFER', src)
         if not (helper_start <= m.start() < helper_end)]
assert not adhoc, f"ad-hoc DEFER gate(s) outside the precondition helpers at {adhoc}"
PY
then
  ok "opposite-edge: every deferral gate is ordered after the cooldown check and before the stamp and the multi-GB staging"
else
  fail "opposite-edge: a zero-work deferral gate is mis-ordered, or hand-rolls the exit outside the precondition helpers"
fi

if python3 - "$ROOT/scripts/tart-base-refresh.sh" <<'PY'
import sys
src = open(sys.argv[1], encoding="utf-8").read()
clear_blocker = src.rindex("\nclear_blocker\n")
live_stage = src.index('stage_live_host_dyld_cache_for_reclaim "$version" "$build"')
doctor = src.index('if "$MEM" doctor')
done = src.index('log "DONE: refreshed Tart bases selected')
assert clear_blocker < live_stage < doctor < done, (clear_blocker, live_stage, doctor, done)
PY
then
  ok "opposite-edge: verified Tart refresh stages the live dyld cache before the final doctor check"
else
  fail "opposite-edge: live dyld staging is not tied to the verified Tart refresh success path"
fi

# ------------- opposite edge 2b: a preserving deferral keeps the blocker it keys off intact
mkdir -p "$TMP/root/scripts"
cp "$ROOT/scripts/tart-base-refresh.sh" "$TMP/root/scripts/tart-base-refresh.sh"
touch -t 200001010000 "$TMP/root/scripts/tart-base-refresh.sh"

run_defer_preserving() {
  set +e
  (
    export APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="/usr/bin/true"
    set --
    source "$TMP/refresh-functions.sh"
    defer_precondition_preserving \
      "current SIP-off guest-agent blocker already records the live failure"
  ) >/dev/null 2>&1
  CASE_RC=$?
  set -e
}

cat >"$BLOCKER_FILE" <<'JSON'
{
  "class": "sipoff-guest-agent-verify-failed",
  "reason": "guest agent verify failed on the built SIP-off candidate",
  "next_action": "change the refresh source before rerunning",
  "host_version": "27.0",
  "host_build": "26A5421a",
  "registry_source": "",
  "blocked_registry_source": "ghcr.io/cirruslabs/macos-tahoe-base:latest",
  "unix": 4102444800
}
JSON
BEFORE_SHA="$(shasum -a 256 "$BLOCKER_FILE" | awk '{print $1}')"
rm -f "$LAST_FILE"
run_defer_preserving
[ "$CASE_RC" -eq 0 ] || fail "opposite-edge: a preserving deferral must exit 0, got $CASE_RC"
[ "$(shasum -a 256 "$BLOCKER_FILE" | awk '{print $1}')" = "$BEFORE_SHA" ] \
  && ok "opposite-edge: the preserving deferral left the blocker it keys off byte-intact" \
  || fail "opposite-edge: the preserving deferral rewrote its own trigger blocker; the gate stops firing next run"
[ -f "$LAST_FILE" ] \
  && fail "opposite-edge: the preserving deferral stamped the cooldown; a zero-work defer must not burn the 6h retry window" \
  || ok "opposite-edge: the preserving deferral did not consume the cooldown"

# ------------- opposite edge 2c: the SIP-off guest-agent gate stays build-bounded
gate_fires() {
  GATE_VERSION="$1"; GATE_BUILD="$2"
  set +e
  (
    export APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="/usr/bin/true"
    v="$GATE_VERSION"; b="$GATE_BUILD"
    set --
    source "$TMP/refresh-functions.sh"
    sipoff_guest_agent_blocker_current "$v" "$b"
  ) >/dev/null 2>&1
  GATE_RC=$?
  set -e
}

gate_fires "27.0" "26A5421a"
[ "$GATE_RC" -eq 0 ] \
  && ok "opposite-edge: the SIP-off guest-agent gate still fires for the live host build" \
  || fail "opposite-edge: the SIP-off guest-agent gate no longer fires for the build its blocker records"

gate_fires "27.1" "26B1234a"
[ "$GATE_RC" -ne 0 ] \
  && ok "opposite-edge: the SIP-off guest-agent gate stays build-bounded" \
  || fail "opposite-edge: the SIP-off guest-agent gate leaked across host builds and would deadlock the next build"

# ------------------------------------- opposite edge 3: the hard abort is typed as well
grep -q 'write_blocker "host-exact-restore-ipsw-missing"' "$ROOT/scripts/tart-base-refresh.sh" \
  && ok "opposite-edge: the missing-IPSW abort publishes a typed blocker too" \
  || fail "opposite-edge: the missing-IPSW abort still exits 1 with no typed blocker"

[ "$FAIL" = 0 ] && echo "PASS scripts/test-tart-base-refresh-precondition.sh"
exit "$FAIL"
