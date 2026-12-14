#!/bin/bash
# EXECUTING regression test for the Tart VM health watchdog recovery ladder.
#
# The sibling contract test only asserts the ladder's TEXT. That let a control-flow
# defect ship: under `set -e` a bare `run_smoke_test "$b"` followed by `rc=$?`
# aborts the whole tick on the first UNHEALTHY base, so deep_cleanup, the retry,
# the failure counter, the state file, the NO_REBOOT alert, and every later base
# became unreachable while the text contract still passed. This test RUNS the real
# script against stubbed tart/sudo/ps/appleworm-mem and asserts the ladder executes.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d "/tmp/appleworm-watchdog-recovery-test.XXXXXX")"
LOCKROOT="/tmp/$(basename "$TMP").lock"
cleanup() { rm -rf "$TMP" "$LOCKROOT" 2>/dev/null || true; }
trap cleanup EXIT

mkdir -p "$TMP/scripts" "$TMP/logs" "$TMP/work" "$TMP/bin" "$TMP/state" "$TMP/config"
for helper in tart-vm-health-watchdog.sh tart-lock-root.sh bounded-command.sh \
  tart-network-preflight.sh reap-stale-tart-runners.py; do
  cp "$ROOT/scripts/$helper" "$TMP/scripts/$helper"
done
chmod +x "$TMP/scripts/"*.sh "$TMP/scripts/"*.py
: >"$TMP/config/lab-resources.yaml"

# --- stubs: no real sudo, no real VMs, no real process kills -----------------
cat >"$TMP/bin/sudo" <<'STUB'
#!/bin/bash
# Drop sudo's own flags and run the command as the current user.
while [ "$#" -gt 0 ]; do
  case "$1" in
    -u) shift 2 ;;
    -n|-k|-H|-E) shift ;;
    *) break ;;
  esac
done
# run_as_owner() hardcodes `env PATH="/opt/homebrew/bin:...:$PATH"`, which puts
# the REAL tart ahead of this test's stub dir. Left alone, deep_cleanup then runs
# `tart delete` against the LIVE fleet: the first run of this test destroyed the
# retained appleworm-vm-25e253-jsc-b4c9 and appleworm-vm-25f71-yarr guests. Force every
# PATH assignment back to the stub-first PATH so no real VM binary is reachable.
args=()
for a in "$@"; do
  case "$a" in
    PATH=*) args+=("PATH=$PATH") ;;
    *) args+=("$a") ;;
  esac
done
exec "${args[@]}"
STUB
cat >"$TMP/bin/tart" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >>"$APPLEWORM_TEST_STATE/tart.calls"
if [ "${1:-}" = "list" ]; then
  cat "${APPLEWORM_TEST_TART_LIST:-/dev/null}" 2>/dev/null || echo '[]'
  exit 0
fi
exit 0
STUB
# Empty process table: the reapers must select nothing, so no real host process
# is ever signalled by this test.
printf '#!/bin/bash\nexit 0\n' >"$TMP/bin/ps"
cat >"$TMP/bin/appleworm-mem-stub" <<'STUB'
#!/bin/bash
sub="${1:-}"
case "$sub" in
  lab-resources)
    case " $* " in
      *" -clone-prefix "*) printf '%s\n' "test-vm" ;;
      *) printf '%s\n' "base-a base-b" ;;
    esac
    exit 0 ;;
  feedback) printf '%s\n' "$*" >>"$APPLEWORM_TEST_STATE/feedback.calls"; exit 0 ;;
  intervene) printf '%s\n' "$*" >>"$APPLEWORM_TEST_STATE/intervene.calls"; exit 0 ;;
  verify-vm)
    base=""
    profile=""
    while [ "$#" -gt 0 ]; do
      case "$1" in -base) base="$2"; shift 2 ;; -profile) profile="$2"; shift 2 ;; *) shift ;; esac
    done
    if [ -n "$profile" ]; then
      printf '%s\n' "$profile" >>"$APPLEWORM_TEST_STATE/gui.calls"
      case "${APPLEWORM_TEST_GUI_PLAN:-pass}" in
        pass) printf 'smoke ok\n'; exit 0 ;;
        *) printf '{"status":"gui_session_absent"}\n'; exit 1 ;;
      esac
    fi
    printf '%s\n' "$base" >>"$APPLEWORM_TEST_STATE/verifyvm.calls"
    n="$(grep -c "^${base}$" "$APPLEWORM_TEST_STATE/verifyvm.calls" 2>/dev/null || echo 0)"
    case "${APPLEWORM_TEST_PLAN:-all-fail}" in
      all-pass) printf 'smoke ok\n'; exit 0 ;;
      fail-then-pass) if [ "$n" -ge 2 ]; then printf 'smoke ok\n'; exit 0; fi
        printf '{"status":"boot_timeout"}\n'; exit 1 ;;
      *) printf '{"status":"boot_timeout"}\n'; exit 1 ;;
    esac ;;
esac
exit 0
STUB
chmod +x "$TMP/bin/"*

# PRE-FLIGHT INTERCEPTION ORACLE. Prove, under the exact env run_as_owner builds,
# that `tart` resolves to the stub before the watchdog is allowed to run. Without
# this the stubs look installed while the real binary is what actually executes,
# and a stuck-state recovery deletes live VMs.
resolved="$(PATH="$TMP/bin:$PATH" sudo -u "$(id -un)" env \
  PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$TMP/bin:$PATH" \
  HOME="$HOME" command -v tart 2>/dev/null || true)"
if [ "$resolved" != "$TMP/bin/tart" ]; then
  echo "FAIL: tart stub not intercepting under run_as_owner env (resolved='$resolved'); refusing to run watchdog against the live fleet" >&2
  exit 1
fi
# Compare NAMES only: `tart list` also prints a relative "Accessed" column that
# ticks over on its own and would make this checker flaky rather than safe.
# Ignore live numeric verify-vm clones; the real hunter can legitimately create
# or reap appleworm-vm-<pid> while this regression test is running. Retained named
# guests and protected bases remain in scope for the blast-radius oracle below.
live_fleet_names() {
  command -v tart >/dev/null 2>&1 || return 0
  tart list --format json 2>/dev/null | \
    python3 -c 'import json,os,re,sys
try: rows=json.load(sys.stdin)
except Exception: raise SystemExit(0)
names=[]
for r in rows:
    name=r.get("Name","")
    if re.fullmatch(r"appleworm-vm-[0-9]+", name):
        continue
    live_prefix = os.environ.get("LIVE_CLONE_PREFIX", "").strip()
    if live_prefix and re.fullmatch(re.escape(live_prefix) + r"-[0-9]+", name):
        continue
    names.append(name)
print("\n".join(sorted(names)))' 2>/dev/null || true
}
# The live verify-vm clone prefix comes from the real lab inventory; ephemeral
# clones of either ownership class come and go with live hunter cycles.
LIVE_CLONE_PREFIX="$("${APPLEWORM_LIVE_MEM_BIN:-$ROOT/bin/appleworm-mem}" lab-resources -config "$ROOT/config/lab-resources.yaml" -clone-prefix 2>/dev/null || true)"
export LIVE_CLONE_PREFIX
fleet_before="$(live_fleet_names)"

run_tick() {
  # $1 = plan, $2 = tart list fixture file (may be empty string), $3 = optional stale failure seed
  if [ "${APPLEWORM_TEST_KEEP_STATE:-0}" != "1" ]; then
    rm -rf "$TMP/state" "$TMP/work/tart-health-watchdog"
  fi
  rm -f "$TMP/logs/tart-vm-health-watchdog.log" "$TMP/state/gui.calls" "$TMP/state/verifyvm.calls"
  mkdir -p "$TMP/state"
  if [ -n "${3:-}" ]; then
    mkdir -p "$TMP/work/tart-health-watchdog"
    printf '{"consecutive_failures":%s,"last_tick":1}\n' "$3" >"$TMP/work/tart-health-watchdog/state.json"
  fi
  APPLEWORM_ROOT="$TMP" \
  APPLEWORM_LAB_RESOURCES_CONFIG="$TMP/config/lab-resources.yaml" \
  APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem-stub" \
  APPLEWORM_OWNER_USER="$(id -un)" \
  APPLEWORM_TART_LOCK_ROOT="$LOCKROOT" \
  APPLEWORM_TART_NETWORK_PREFLIGHT=0 \
  APPLEWORM_TART_WATCHDOG_NO_REBOOT=1 \
  APPLEWORM_TART_HEALTH_SMOKE_TIMEOUT_SECONDS=30 \
  APPLEWORM_TART_GUI_PROBE_INTERVAL_SECONDS="${APPLEWORM_TEST_GUI_INTERVAL:-0}" \
  APPLEWORM_TART_GUI_PROBE_RETRY_SECONDS="${APPLEWORM_TEST_GUI_RETRY:-3600}" \
  APPLEWORM_TEST_GUI_PLAN="${APPLEWORM_TEST_GUI_PLAN:-pass}" \
  APPLEWORM_TEST_STATE="$TMP/state" \
  APPLEWORM_TEST_PLAN="$1" \
  APPLEWORM_TEST_TART_LIST="${2:-}" \
  PATH="$TMP/bin:$PATH" \
    bash "$TMP/scripts/tart-vm-health-watchdog.sh"
  rm -rf "$LOCKROOT"
}

fail() { echo "FAIL: $*" >&2; echo "--- watchdog log ---" >&2; cat "$TMP/logs/tart-vm-health-watchdog.log" >&2 2>/dev/null || true; exit 1; }
calls() { [ -f "$TMP/state/verifyvm.calls" ] || { echo 0; return; }; wc -l <"$TMP/state/verifyvm.calls" | tr -d ' '; }
failures() { python3 -c "import json;print(json.load(open('$TMP/work/tart-health-watchdog/state.json')).get('consecutive_failures'))" 2>/dev/null || echo missing; }
logged() { grep -qF "$1" "$TMP/logs/tart-vm-health-watchdog.log" 2>/dev/null; }

echo '[]' >"$TMP/empty-fleet.json"
# A stopped fleet holding one ephemeral verify-vm clone (dead owner pid), one
# RETAINED named CVE-victim guest, and one protected base.
printf '%s\n' '[{"Name":"appleworm-vm-999999","State":"stopped"},{"Name":"appleworm-vm-25f71-yarr","State":"stopped"},{"Name":"base-a","State":"stopped"},{"Name":"test-vm-999998","State":"stopped"},{"Name":"test-vm-retained-guest","State":"stopped"}]' >"$TMP/mixed-fleet.json"
printf '%s\n' '[{"Name":"appleworm-vm-busy","State":"running"}]' >"$TMP/full-fleet.json"

# 1. RED case the defect produced: every smoke fails. The ladder must run.
run_tick all-fail "$TMP/empty-fleet.json"
logged "CLEANUP: starting stuck-state recovery" || fail "deep_cleanup never ran on an UNHEALTHY base"
[ "$(calls)" = "4" ] || fail "expected 4 smokes (2 bases x smoke+retry), got $(calls)"
grep -qx "base-b" "$TMP/state/verifyvm.calls" || fail "second protected base was never smoked (early exit)"
[ "$(failures)" = "2" ] || fail "consecutive_failures not persisted, got $(failures)"
grep -q "tart-vm-health-watchdog-no-reboot-" "$TMP/state/feedback.calls" || fail "NO_REBOOT typed alert never emitted"
grep -q "failure-class transient-infra" "$TMP/state/feedback.calls" || fail "NO_REBOOT alert missing typed observation"

# 2. Opposite edge: healthy smokes must not run cleanup and must not count failure.
run_tick all-pass "$TMP/empty-fleet.json"
! logged "CLEANUP: starting stuck-state recovery" || fail "cleanup ran on a healthy tick"
[ "$(calls)" = "2" ] || fail "healthy tick must smoke each base exactly once, got $(calls)"
[ "$(failures)" = "0" ] || fail "healthy tick must record zero failures, got $(failures)"
[ ! -s "$TMP/state/feedback.calls" ] || fail "healthy tick must not emit a NO_REBOOT alert"

# 2b. Stale failure streak edge: current healthy smoke clears old failures
# instead of rebooting from a previous tick's counter.
run_tick all-pass "$TMP/empty-fleet.json" 22
logged "RESET: healthy smoke cleared stale consecutive_failures=22" || fail "healthy tick did not log stale failure reset"
[ "$(failures)" = "0" ] || fail "healthy tick must clear stale failures, got $(failures)"
[ ! -s "$TMP/state/feedback.calls" ] || fail "stale healthy tick must not emit a NO_REBOOT alert"

# 3. Recovery edge: cleanup+retry succeeding must clear the tick, not count it.
run_tick fail-then-pass "$TMP/empty-fleet.json"
logged "RECOVERED base=base-a" || fail "successful cleanup+retry must log RECOVERED"
[ "$(failures)" = "0" ] || fail "a recovered tick must not count a failure, got $(failures)"
[ ! -s "$TMP/state/feedback.calls" ] || fail "a recovered tick must not emit a NO_REBOOT alert"

# 4. Contention edge: a full fleet defers without manufacturing a failure.
run_tick all-fail "$TMP/full-fleet.json"
[ "$(calls)" = "0" ] || fail "full fleet must defer before invoking verify-vm, got $(calls)"
! logged "CLEANUP: starting stuck-state recovery" || fail "fleet contention must not trigger stuck-state recovery"
[ ! -s "$TMP/state/feedback.calls" ] || fail "fleet contention must not emit a NO_REBOOT alert"

# 5. Blast radius: a stuck-state recovery may delete an ephemeral clone whose owner
#    pid is gone, and must never delete a retained named guest or a protected base.
run_tick all-fail "$TMP/mixed-fleet.json"
logged "CLEANUP: starting stuck-state recovery" || fail "recovery must run for the blast-radius case"
grep -q "delete appleworm-vm-999999" "$TMP/state/tart.calls" || fail "orphaned ephemeral clone was not reaped"
! grep -q "delete appleworm-vm-25f71-yarr" "$TMP/state/tart.calls" || fail "retained CVE-victim guest was deleted by a health tick"
! grep -q "delete base-a" "$TMP/state/tart.calls" || fail "protected base was deleted by a health tick"
grep -q "delete test-vm-999998" "$TMP/state/tart.calls" || fail "orphaned clone with the configured clone prefix was not reaped"
! grep -q "delete test-vm-retained-guest" "$TMP/state/tart.calls" || fail "retained guest with the configured clone prefix was deleted"

# 6. gui-session capability probe: a healthy tick with the probe due runs exactly
#    one graphics-profile SIP-on smoke and stamps the watchdog state.
gui_calls() { [ -f "$TMP/state/gui.calls" ] || { echo 0; return; }; wc -l <"$TMP/state/gui.calls" | tr -d ' '; }
gui_state() { python3 -c "import json;print(json.load(open('$TMP/work/tart-health-watchdog/state.json')).get('$1'))" 2>/dev/null || echo missing; }
APPLEWORM_TEST_GUI_INTERVAL=3600 run_tick all-pass "$TMP/empty-fleet.json"
[ "$(gui_calls)" = "1" ] || fail "due gui probe must run exactly once on a healthy tick, got $(gui_calls)"
grep -qx "gui-victim" "$TMP/state/gui.calls" || fail "gui probe must use the graphics profile"
logged "GUI_PROBE_OK" || fail "successful gui probe must log GUI_PROBE_OK"
[ "$(gui_state last_gui_probe_rc)" = "0" ] || fail "gui probe rc not recorded, got $(gui_state last_gui_probe_rc)"
case "$(gui_state last_gui_probe)" in 0|missing|None) fail "gui probe stamp missing" ;; esac
[ "$(calls)" = "2" ] || fail "gui probe must not change the base smoke count, got $(calls)"

# 6b. Within the interval the probe is not repeated.
APPLEWORM_TEST_KEEP_STATE=1 APPLEWORM_TEST_GUI_INTERVAL=3600 run_tick all-pass "$TMP/empty-fleet.json"
[ "$(gui_calls)" = "0" ] || fail "gui probe repeated inside its interval, got $(gui_calls)"

# 6c. A failed probe is recorded, is not a fleet failure, and retries after the retry window.
APPLEWORM_TEST_GUI_PLAN=absent APPLEWORM_TEST_GUI_INTERVAL=3600 run_tick all-pass "$TMP/empty-fleet.json"
logged "GUI_PROBE_FAIL rc=1" || fail "failed gui probe must log GUI_PROBE_FAIL"
[ "$(failures)" = "0" ] || fail "failed gui probe must not count as a fleet failure, got $(failures)"
[ "$(gui_state last_gui_probe_rc)" = "1" ] || fail "failed gui probe rc not recorded"
[ ! -s "$TMP/state/feedback.calls" ] || fail "failed gui probe must not emit a NO_REBOOT alert"
APPLEWORM_TEST_KEEP_STATE=1 APPLEWORM_TEST_GUI_RETRY=0 APPLEWORM_TEST_GUI_INTERVAL=3600 run_tick all-pass "$TMP/empty-fleet.json"
[ "$(gui_calls)" = "1" ] || fail "failed gui probe must retry after the retry window, got $(gui_calls)"

# 6d. An unhealthy fleet tick never runs the gui probe.
APPLEWORM_TEST_GUI_INTERVAL=3600 run_tick all-fail "$TMP/empty-fleet.json"
[ "$(gui_calls)" = "0" ] || fail "gui probe ran on an unhealthy fleet tick"

# 7. Hosting of the autonomous victim-base demand consumer: opt-in via the data/ marker, invoked
#    once per tick as the owner, and fault-isolated (a failing builder never fails a health tick).
cat >"$TMP/scripts/tart-victim-demand-builder.py" <<'STUB'
import os, sys
open(os.path.join(os.environ["APPLEWORM_TEST_STATE"], "builder.calls"), "a").write("root=%s\n" % os.environ.get("APPLEWORM_ROOT"))
sys.exit(int(os.environ.get("APPLEWORM_TEST_BUILDER_RC", "0")))
STUB
mkdir -p "$TMP/data"
rm -f "$TMP/data/TART_VICTIM_DEMAND_BUILDER_ENABLED"
run_tick all-pass "$TMP/empty-fleet.json"
[ ! -s "$TMP/state/builder.calls" ] || fail "demand builder ran without the opt-in marker"
touch "$TMP/data/TART_VICTIM_DEMAND_BUILDER_ENABLED"
run_tick all-pass "$TMP/empty-fleet.json"
[ "$(wc -l <"$TMP/state/builder.calls" | tr -d ' ')" = "1" ] || fail "demand builder must run exactly once per enabled tick"
grep -qx "root=$TMP" "$TMP/state/builder.calls" || fail "demand builder not given APPLEWORM_ROOT"
APPLEWORM_TEST_BUILDER_RC=1 run_tick all-pass "$TMP/empty-fleet.json"
logged "WARN: tart-victim-demand-builder exited non-zero" || fail "builder failure must be logged"
[ "$(failures)" = "0" ] || fail "a failing demand builder must not count as a fleet failure, got $(failures)"
[ "$(calls)" = "2" ] || fail "a failing demand builder must not skip the smokes, got $(calls)"
rm -f "$TMP/data/TART_VICTIM_DEMAND_BUILDER_ENABLED"

# Safety checker: the live Tart fleet must be byte-identical after the run.
fleet_after="$(live_fleet_names)"
if [ "$fleet_before" != "$fleet_after" ]; then
  echo "FAIL: live Tart fleet changed during the test" >&2
  diff <(printf '%s\n' "$fleet_before") <(printf '%s\n' "$fleet_after") >&2 || true
  exit 1
fi

echo "tart watchdog recovery ladder: PASS"
