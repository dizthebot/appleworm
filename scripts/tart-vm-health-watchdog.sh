#!/bin/bash
# Tart VM health watchdog.
#
# Detects a stuck host Virtualization.Framework state where Tart VMs start but
# the guest agent never connects ("Failed to connect to the VM using its control
# socket... is the Tart Guest Agent running?"). The old behaviour rebooted the
# host on the second consecutive failure. This version treats reboot as the last
# resort: it first kills stuck VM processes, reaps orphaned APPLEWORM VMs, and reruns
# the guest-agent smoke test in the same tick. Only if the cleanup+retry still
# fails does it count a failure toward recovery reboot.
#
# Runs as root via com.appleworm.tart-vm-health-watchdog.plist. Tart operations are
# executed as the VM owner (APPLEWORM_OWNER_USER) so the Tart store lock and base
# ownership stay consistent.
set -euo pipefail

ROOT="${APPLEWORM_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
# Ensure relative paths (data/learning, work/, logs/) resolve inside the APPLEWORM
# checkout regardless of launchd's default working directory.
cd "$ROOT"
LAB_CONFIG="${APPLEWORM_LAB_RESOURCES_CONFIG:-$ROOT/config/lab-resources.yaml}"
OWNER_USER="${APPLEWORM_OWNER_USER:-user}"
MEM="${APPLEWORM_MEM_BIN:-$ROOT/bin/appleworm-mem}"
STATE_DIR="$ROOT/work/tart-health-watchdog"
STATE="$STATE_DIR/state.json"
MARKER="$STATE_DIR/last-recovery-reboot"
LOG="$ROOT/logs/tart-vm-health-watchdog.log"
FAILURES_BEFORE_REBOOT="${APPLEWORM_TART_HEALTH_FAILURES:-2}"
REBOOT_COOLDOWN_HOURS="${APPLEWORM_TART_HEALTH_REBOOT_COOLDOWN:-4}"
SMOKE_TIMEOUT_SECONDS="${APPLEWORM_TART_HEALTH_SMOKE_TIMEOUT_SECONDS:-1800}"
# Periodic gui-session capability probe cadence (see run_gui_capability_probe).
# 0 disables the probe. A failed probe is retried after the shorter retry window.
GUI_PROBE_INTERVAL_SECONDS="${APPLEWORM_TART_GUI_PROBE_INTERVAL_SECONDS:-21600}"
GUI_PROBE_RETRY_SECONDS="${APPLEWORM_TART_GUI_PROBE_RETRY_SECONDS:-3600}"
GUI_PROBE_PROFILE="${APPLEWORM_TART_GUI_PROBE_PROFILE:-gui-victim}"
TEST_VM="appleworm-tart-health-test-$$"
NO_REBOOT="${APPLEWORM_TART_WATCHDOG_NO_REBOOT:-0}"

if ! [[ "$SMOKE_TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]]; then
  echo "invalid APPLEWORM_TART_HEALTH_SMOKE_TIMEOUT_SECONDS=$SMOKE_TIMEOUT_SECONDS" >&2
  exit 64
fi

log() {
  echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $$ $*" >>"$LOG"
}

mkdir -p "$STATE_DIR" "$ROOT/logs"

# Determine which protected bases to test. The doctor looks for
# `verify-vm:<base>` smoke observations for every protected base; if any are
# stale/missing it fails Tart VM health. Run smoke tests for all configured
# protected bases (SIP-on and SIP-off) each tick.
bases=()
if [ -x "$MEM" ] && [ -f "$LAB_CONFIG" ]; then
  # lab-resources prints protected base names space-separated on one line.
  for b in $(sudo -u "$OWNER_USER" "$MEM" lab-resources -config "$LAB_CONFIG" -protected-tart-bases 2>/dev/null || true); do
    [ -n "$b" ] && bases+=("$b")
  done
fi
if [ ${#bases[@]} -eq 0 ]; then
  log "ABORT: no protected Tart bases configured"
  exit 0
fi

# Acquire the same store lock that tart-guard and tart-base-refresh use so we
# never race a clone/stop operation.
LOCKROOT="${APPLEWORM_TART_LOCK_ROOT:-/tmp/appleworm-tart-$(id -u "$OWNER_USER")}"
LOCKDIR="${APPLEWORM_TART_LOCKDIR:-$LOCKROOT/appleworm-tart-store.lock.d}"
acquired=0
"$ROOT/scripts/tart-lock-root.sh" "$LOCKROOT" "$OWNER_USER"
cleanup_lock() {
  rm -f "$LOCKDIR/owner.pid" 2>/dev/null || true
  rmdir "$LOCKDIR" 2>/dev/null || true
}
acquire_lock() {
  acquired=0
  for _ in $(seq 1 60); do
    if mkdir "$LOCKDIR" 2>/dev/null; then
      acquired=1
      printf '%s\n' "$$" > "$LOCKDIR/owner.pid"
      return 0
    fi
    sleep 1
  done
  return 1
}
if ! acquire_lock; then
  log "BUSY: could not acquire Tart store lock; skipping this tick"
  exit 0
fi
trap cleanup_lock EXIT INT TERM

# Run the test as the VM owner so file ownership and Tart's TCC/entitlement
# context match normal APPLEWORM usage.
run_as_owner() {
  sudo -u "$OWNER_USER" env PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH" HOME="/Users/$OWNER_USER" "$@"
}

protected_bases() {
  run_as_owner "$MEM" lab-resources -config "$LAB_CONFIG" -protected-tart-bases 2>/dev/null || true
}

# The configured verify-vm clone prefix (tart.clone_prefix). Read from the lab
# inventory, never re-typed here, so the shell reapers and the Go reaper agree.
clone_prefix() {
  run_as_owner "$MEM" lab-resources -config "$LAB_CONFIG" -clone-prefix 2>/dev/null || true
}

# Deletion candidates for deep_cleanup: APPLEWORM-owned EPHEMERAL clones only.
#
# Ownership is the `appleworm-` class OR the configured tart.clone_prefix, exactly as
# ephemeralTartClonePID() derives it; matching only `appleworm-` never reaped an
# orphaned verify-vm clone named with the live prefix (`avhs-vm-<pid>`).
# This mirrors ephemeralTartClonePID() in cmd/appleworm-mem/verifyvm.go, documented
# there as "the single derivation of clone, not retained guest": the segment
# after the final `-` must parse as a positive integer owner pid, and the owner
# must be gone. A bare `startswith("appleworm-")` filter made every long-lived named
# guest a deletion candidate, so one stuck-state recovery destroyed the retained
# CVE-victim guests appleworm-vm-25e253-jsc-b4c9 and appleworm-vm-25f71-yarr (2026-09-03).
# A retained guest is registered or deleted by an operator, never reaped by a
# health tick.
appleworm_vms() {
  local protected prefix
  protected="$(protected_bases)"
  prefix="$(clone_prefix)"
  run_as_owner tart list --format json 2>/dev/null | \
    APPLEWORM_TART_PROTECTED_BASES="$protected" APPLEWORM_TART_CLONE_PREFIX="$prefix" python3 -c '
import json, os, subprocess, sys
try:
    rows = json.load(sys.stdin)
except Exception:
    raise SystemExit(0)
protected = set(os.environ.get("APPLEWORM_TART_PROTECTED_BASES", "").split())
owner_prefixes = ["appleworm-"]
clone_prefix = os.environ.get("APPLEWORM_TART_CLONE_PREFIX", "").strip()
if clone_prefix and clone_prefix + "-" != "appleworm-":
    owner_prefixes.append(clone_prefix + "-")


def owner_pid(name):
    if name in protected or not any(name.startswith(p) and len(name) > len(p) for p in owner_prefixes):
        return None
    head, sep, tail = name.rpartition("-")
    if not sep or not tail.isdigit():
        return None
    pid = int(tail)
    return pid if pid > 0 else None


def gone(pid):
    # ps answers for any owner, so a live clone owned by a running verify-vm is
    # never selected. An unreadable process table fails safe toward KEEPING.
    try:
        out = subprocess.run(["ps", "-p", str(pid), "-o", "pid="],
                             capture_output=True, text=True)
    except Exception:
        return False
    return not out.stdout.strip()


for row in rows:
    name = row.get("Name", "")
    pid = owner_pid(name)
    if pid is not None and gone(pid):
        print(name)
' 2>/dev/null || true
}

# Cheap admission gate for periodic smoke probes. Do not start verify-vm (and
# therefore do not create a feedback action) when the Tart fleet is already at
# its configured capacity. verify-vm repeats this check under its own run-slot
# lock, which closes the race between this read-only preflight and admission.
# Go owns the cap (env override > lab-resources tart.max_concurrent > default); fail closed to 1.
tart_max_concurrent() {
  local cap
  cap="$(cd "$ROOT" && "$MEM" lab-resources -tart-max-concurrent 2>/dev/null)" || cap=""
  if ! [[ "$cap" =~ ^[1-9][0-9]*$ ]]; then
    echo "WARN tart cap: lab-resources -tart-max-concurrent unavailable; failing closed to 1" >&2
    cap=1
  fi
  printf '%s\n' "$cap"
}

tart_fleet_has_capacity() {
  local cap
  cap="$(tart_max_concurrent)"
  run_as_owner tart list --format json 2>/dev/null | \
    APPLEWORM_VERIFY_VM_MAX_CONCURRENT="$cap" python3 -c '
import json, os, sys
try:
    rows = json.load(sys.stdin)
except Exception:
    raise SystemExit(1)
running = sum(
    1 for row in rows
    if str(row.get("State", row.get("state", ""))).lower() == "running"
)
raise SystemExit(0 if running < int(os.environ["APPLEWORM_VERIFY_VM_MAX_CONCURRENT"]) else 1)
'
}

# Kill a process group so shells/children are reaped.
kill_pg() {
  local pid="$1"
  [ -z "$pid" ] && return
  kill -TERM -- -"$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  sleep 1
  kill -KILL -- -"$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
}

# Stop and delete the throwaway test VM, best-effort.
cleanup_test_vm() {
  run_as_owner tart stop "$TEST_VM" >/dev/null 2>&1 || true
  run_as_owner tart delete "$TEST_VM" >/dev/null 2>&1 || true
}

# Reap probe clones left by a killed watchdog or by an early-return path from an
# older version. The exact prefix keeps unrelated APPLEWORM VMs and protected bases
# outside this lifecycle.
reap_stale_test_vms() {
  local vm
  while IFS= read -r vm; do
    [ -z "$vm" ] && continue
    log "CLEANUP: deleting stale health probe $vm"
    run_as_owner tart stop "$vm" >/dev/null 2>&1 || true
    run_as_owner tart delete "$vm" >/dev/null 2>&1 || true
  done < <(
    run_as_owner tart list --format json 2>/dev/null | python3 -c \
      'import json,sys; d=json.load(sys.stdin); print("\n".join(x.get("Name","") for x in d if x.get("Name","").startswith("appleworm-tart-health-test-")))'
  )
}

# Generated raw `tart run ... &` and `tart exec ...` commands can outlive their
# hunter shell and become PPID-1 fleet occupants. Reap only old unmanaged APPLEWORM
# runners; young runs, parent-owned runs, unrelated VMs, and protected bases
# with a live exec are excluded.
reap_stale_unmanaged_runners() {
  local protected orphan_pid
  protected="$(protected_bases)"
  while IFS= read -r orphan_pid; do
    [ -z "$orphan_pid" ] && continue
    log "CLEANUP: stopping stale unmanaged Tart runner pid=$orphan_pid"
    kill_pg "$orphan_pid"
  done < <(
    ps -axo pid=,ppid=,etime=,command= |
      python3 "$ROOT/scripts/reap-stale-tart-runners.py" \
        --protected "$protected" \
        --clone-prefix "$(clone_prefix)" \
        --min-age-seconds 300
  )
}

# A successful clone creates cleanup responsibility even when the runner exits
# through SYSTEM_LIMIT or receives a signal. Keep the store lock until the
# probe has been stopped and deleted.
cleanup_watchdog() {
  cleanup_test_vm
  cleanup_lock
}
trap cleanup_watchdog EXIT INT TERM
reap_stale_test_vms
reap_stale_unmanaged_runners

# Deep cleanup: kill our test VM runner, reap orphaned APPLEWORM VMs, terminate
# lingering tart run processes and old Virtualization helper processes, then
# reset the Tart network preflight. This is the structural fix: clear the
# framework's stuck state without rebooting the host.
deep_cleanup() {
  log "CLEANUP: starting stuck-state recovery"

  # Ensure our own test runner is dead.
  if [ -n "${run_pid:-}" ]; then
    kill_pg "$run_pid"
  fi
  cleanup_test_vm

  # Reap any orphaned APPLEWORM VMs that could hold the framework in a bad state.
  local vm
  for vm in $(appleworm_vms); do
    [ -z "$vm" ] && continue
    log "CLEANUP: stopping orphaned VM $vm"
    run_as_owner tart stop "$vm" >/dev/null 2>&1 || true
    run_as_owner tart delete "$vm" >/dev/null 2>&1 || true
  done

  # Kill lingering tart run processes older than 5 minutes that are running
  # APPLEWORM-owned VMs (appleworm-* or the current test VM). Protected base VMs such as
  # macos-26.5.2-25f84-sipon are left alone so live verify-vm work survives.
  python3 - "$$" <<'PY' | while read -r orphan_pid; do
import re, subprocess, sys, os
watchdog_pgid = os.getpgid(int(sys.argv[1]))
out = subprocess.run(["ps", "-axo", "pid=,pgid=,etime=,command="], capture_output=True, text=True).stdout
for line in out.splitlines():
    parts = line.strip().split(None, 3)
    if len(parts) < 4:
        continue
    pid, pgid, etime, cmd = parts
    if not re.search(r"\btart\s+run\b", cmd):
        continue
    if int(pgid) == watchdog_pgid:
        continue
    m = re.match(r"(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)", etime)
    if not m:
        continue
    days, hours, mins, secs = m.groups()
    total_secs = int(secs or 0) + int(mins or 0) * 60 + int(hours or 0) * 3600 + int(days or 0) * 86400
    if total_secs < 300:
        continue
    tokens = [t for t in cmd.split() if not t.startswith("-")]
    vm = tokens[-1] if tokens else ""
    if vm.startswith("appleworm-") or vm == os.environ.get("TEST_VM", ""):
        print(pid)
PY
    log "CLEANUP: killing lingering tart run pid=$orphan_pid"
    kill -KILL "$orphan_pid" 2>/dev/null || true
  done

  # Reap stale Virtualization helper processes. These sometimes survive a
  # killed VM and block new guest-agent connections.
  python3 - <<'PY' | while read -r helper_pid; do
import re, subprocess
out = subprocess.run(["ps", "-axo", "pid=,etime=,command="], capture_output=True, text=True).stdout
for line in out.splitlines():
    parts = line.strip().split(None, 2)
    if len(parts) < 3:
        continue
    pid, etime, cmd = parts
    if "com.apple.Virtualization." not in cmd:
        continue
    m = re.match(r"(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)", etime)
    if not m:
        continue
    days, hours, mins, secs = m.groups()
    total_secs = int(secs or 0) + int(mins or 0) * 60 + int(hours or 0) * 3600 + int(days or 0) * 86400
    if total_secs < 300:
        continue
    print(pid)
PY
    log "CLEANUP: killing stale Virtualization helper pid=$helper_pid"
    kill -KILL "$helper_pid" 2>/dev/null || true
  done

  # Reset the Tart network preflight if the helper script exists.
  if [ -x "$ROOT/scripts/tart-network-preflight.sh" ]; then
    log "CLEANUP: running tart-network-preflight"
    "$ROOT/scripts/tart-network-preflight.sh" >/dev/null 2>&1 || true
  fi

  log "CLEANUP: completed"
}

# Run a guest-agent smoke test for one protected base using `appleworm-mem verify-vm
# -smoke`. This records a doctor-recognizable `verify-vm:<base>` observation on
# success. Returns 0 if healthy, 1 on failure, 2 if the check should be deferred
# because the Tart fleet is at capacity.
run_smoke_test() {
  local b="$1"
  log "TEST base=$b"
  if ! tart_fleet_has_capacity; then
    log "SYSTEM_LIMIT base=$b: fleet full before smoke; deferring health check"
    return 2
  fi
  set +e
  local out rc
  # Use a unique repair method each tick so a prior transient-infra failure
  # cannot permanently block the periodic watchdog smoke. The method is just
  # the tick time; the real repair is "waited for next watchdog cycle".
  local method
  method="watchdog-$(date +%s)"
  out="$(
    "$ROOT/scripts/bounded-command.sh" --deadline "$SMOKE_TIMEOUT_SECONDS" -- \
      sudo -u "$OWNER_USER" env \
        PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH" \
        HOME="/Users/$OWNER_USER" \
        "$MEM" verify-vm -smoke -base "$b" -repair-method "$method" 2>&1
  )"
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    log "HEALTHY base=$b"
    return 0
  fi
  if echo "$out" | grep -q '^DEADLINE_EXCEEDED=1$'; then
    log "UNHEALTHY base=$b rc=$rc: smoke deadline exceeded after ${SMOKE_TIMEOUT_SECONDS}s"
    return 1
  fi
  # Typed gui-session block first: a parked-by-gui-session run-slot message must not be
  # swallowed by the generic contention regex below (it masked a stranded fleet for 2+ days).
  if echo "$out" | grep -qiE 'failure_subtype[=: "]+gui-session|parked by prior gui-session'; then
    log "GUI_SESSION_ABSENT base=$b rc=$rc: no Aqua session for the VM owner; unhealthy"
    return 1
  fi
  if echo "$out" | grep -qiE "system limit|exceeds the system limit|run-slot contention|fleet full|fleet capacity"; then
    log "SYSTEM_LIMIT base=$b: deferring health check"
    return 2
  fi
  log "UNHEALTHY base=$b rc=$rc: $out"
  return 1
}

# Load failure counter.
failures=0
if [ -f "$STATE" ]; then
  failures="$(python3 -c "import json,sys; print(json.load(open('$STATE')).get('consecutive_failures',0))" 2>/dev/null || echo 0)"
fi

# Periodic gui-session capability probe. The gui-session resource re-probe gate
# (internal/huntstrategy/learning/resource_reprobe.go) re-admits parked
# gui-session escalations only while the measured gui_capable_sipon_aqua_session
# capability is positive, and the ONLY producer of that measurement is a
# verify-vm run whose profile has graphics. Parked gui-session leads are never
# leased, so without a periodic producer the measurement is never taken and every
# gui-session park deadlocks: on 2026-12-13 10 open escalations sat parked 10-45
# days while the capability snapshot had never been written once. verify-vm
# records the measurement both ways (1 on a live Aqua session, 0 on regression),
# so this probe only supplies the cadence; it never asserts the capability itself,
# and a failed probe is not a fleet failure.
gui_probe_due() {
  [ "$GUI_PROBE_INTERVAL_SECONDS" -gt 0 ] || return 1
  python3 - "$STATE" "$GUI_PROBE_INTERVAL_SECONDS" "$GUI_PROBE_RETRY_SECONDS" <<'PYDUE'
import json, sys, time
path, interval, retry = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
try:
    data = json.load(open(path))
except Exception:
    data = {}
last = int(data.get("last_gui_probe") or 0)
window = interval if int(data.get("last_gui_probe_rc") or 0) == 0 else min(interval, retry)
sys.exit(0 if time.time() - last >= window else 1)
PYDUE
}

record_gui_probe() {
  python3 - "$STATE" "$1" <<'PYREC'
import json, os, sys, time
path, rc = sys.argv[1], int(sys.argv[2])
os.makedirs(os.path.dirname(path), exist_ok=True)
try:
    data = json.load(open(path))
except Exception:
    data = {}
data["last_gui_probe"] = int(time.time())
data["last_gui_probe_rc"] = rc
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(data, f, indent=2)
os.replace(tmp, path)
PYREC
}

run_gui_capability_probe() {
  if ! tart_fleet_has_capacity; then
    log "GUI_PROBE_DEFER: fleet full; gui-session capability probe retried next tick"
    return 0
  fi
  log "GUI_PROBE profile=$GUI_PROBE_PROFILE sip=on"
  set +e
  local out rc
  out="$(
    "$ROOT/scripts/bounded-command.sh" --deadline "$SMOKE_TIMEOUT_SECONDS" -- \
      sudo -u "$OWNER_USER" env \
        PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH" \
        HOME="/Users/$OWNER_USER" \
        "$MEM" verify-vm -smoke -sip-on -profile "$GUI_PROBE_PROFILE" -repair-method "watchdog-gui-$(date +%s)" 2>&1
  )"
  rc=$?
  set -e
  record_gui_probe "$rc"
  if [ "$rc" -eq 0 ]; then
    log "GUI_PROBE_OK: SIP-on guest reached an Aqua session; gui-session capability measured"
  else
    log "GUI_PROBE_FAIL rc=$rc: $(printf '%s' "$out" | tail -3 | tr '\n' ' ' | cut -c1-300)"
  fi
  return 0
}

# Run smoke tests for every protected base. A single base failure after retry
# increments the consecutive-failure counter; fleet contention defers the tick.
# verify-vm owns this same non-reentrant lifecycle lock, so release the
# watchdog's direct-maintenance lease before invoking it. On a failed smoke we
# reacquire only around deep_cleanup, then release again before the retry.
cleanup_lock

# Autonomous consumer of typed lab-base demand: starts at most ONE detached exact-build victim
# base build per tick (scripts/tart-victim-demand-builder.py owns every gate, the per-build
# backoff, and the typed log logs/tart-victim-demand-builder.log). Opt-in per host: touch
# data/TART_VICTIM_DEMAND_BUILDER_ENABLED to enable, remove it to disable; no reload needed.
# Fault-isolated: a builder failure must never fail or reboot-escalate a health tick.
if [ -f "$ROOT/data/TART_VICTIM_DEMAND_BUILDER_ENABLED" ] && [ -f "$ROOT/scripts/tart-victim-demand-builder.py" ]; then
  run_as_owner env APPLEWORM_ROOT="$ROOT" python3 "$ROOT/scripts/tart-victim-demand-builder.py" >/dev/null 2>>"$LOG" || \
    log "WARN: tart-victim-demand-builder exited non-zero (see logs/tart-victim-demand-builder.log)"
fi

defer=0
healthy=0
tick_failures=0
for b in "${bases[@]}"; do
  # `set -e` aborts the WHOLE tick on a bare failing function call, so the smoke
  # status must be captured through `||`. Written as `run_smoke_test "$b"` +
  # `rc=$?` the shell exited here on the first UNHEALTHY base: deep_cleanup, the
  # retry, the failure counter, the state file, and the reboot/alert escalation
  # were all unreachable, and every later base went untested. On runtime-host.example the
  # sipoff base failed every 15-minute tick from 2026-09-03T00:32 while
  # consecutive_failures stayed frozen at 0 and the sipon base was never smoked.
  rc=0
  run_smoke_test "$b" || rc=$?
  if [ "$rc" -eq 0 ]; then
    healthy=$((healthy + 1))
    continue
  elif [ "$rc" -eq 2 ]; then
    defer=1
    continue
  else
    # Stuck-state recovery: clean up and retry once in the same tick.
    if ! acquire_lock; then
      log "BUSY: could not reacquire Tart store lock for recovery; deferring health check"
      defer=1
      continue
    fi
    deep_cleanup
    cleanup_lock
    rc=0
    run_smoke_test "$b" || rc=$?
    if [ "$rc" -eq 0 ]; then
      log "RECOVERED base=$b: cleanup+retry succeeded"
      healthy=$((healthy + 1))
      continue
    elif [ "$rc" -eq 2 ]; then
      log "SYSTEM_LIMIT_AFTER_CLEANUP base=$b: too many VMs running; deferring health check"
      defer=1
      continue
    else
      tick_failures=$((tick_failures + 1))
      failures=$((failures + 1))
      log "UNHEALTHY base=$b consecutive_failures=$failures"
    fi
  fi
done

# Only on a tick where the fleet itself is healthy: a stuck Virtualization.Framework
# fails the gui probe for a reason that says nothing about Aqua.
if [ "$tick_failures" -eq 0 ] && [ "$defer" -eq 0 ] && [ "$healthy" -gt 0 ] && gui_probe_due; then
  run_gui_capability_probe
fi

if [ "$tick_failures" -eq 0 ]; then
  if [ "$healthy" -gt 0 ]; then
    if [ "$failures" -ne 0 ]; then
      log "RESET: healthy smoke cleared stale consecutive_failures=$failures"
    fi
    failures=0
  elif [ "$defer" -eq 1 ]; then
    log "SYSTEM_LIMIT: all smoke checks deferred; preserving consecutive_failures=$failures"
    exit 0
  fi
fi

if [ "$defer" -eq 1 ] && [ "$failures" -eq 0 ]; then
  # Resource contention only, not a stuck framework. Do not count failure.
  exit 0
fi

# If the existing health check is satisfied, record doctor-recognizable
# verify-vm smoke observations for both configured bases. Releasing the Tart
# store lock first avoids holding it for the duration of the VM runs; verify-vm
# serializes its own base/run slots.
python3 - "$STATE" "$failures" <<'PY'
import json, os, sys, time
path, failures = sys.argv[1:3]
os.makedirs(os.path.dirname(path), exist_ok=True)
data = {}
if os.path.exists(path):
    try:
        with open(path) as f:
            data = json.load(f)
    except Exception:
        pass
data["consecutive_failures"] = int(failures)
data["last_tick"] = int(time.time())
with open(path, "w") as f:
    json.dump(data, f, indent=2)
PY

if [ "$failures" -eq 0 ]; then
  exit 0
fi

# Decide whether to trigger a recovery reboot.
if [ "$failures" -lt "$FAILURES_BEFORE_REBOOT" ]; then
  log "DEFER_REBOOT: failures=$failures threshold=$FAILURES_BEFORE_REBOOT"
  exit 0
fi

last_reboot=0
if [ -f "$MARKER" ]; then
  last_reboot="$(cat "$MARKER" 2>/dev/null || echo 0)"
fi
now=$(date +%s)
cooldown_sec=$((REBOOT_COOLDOWN_HOURS * 3600))
if [ "$last_reboot" -gt 0 ] && [ $((now - last_reboot)) -lt "$cooldown_sec" ]; then
  log "REBOOT_COOLDOWN: last recovery $(( (now - last_reboot) / 60 ))m ago; not rebooting"
  exit 0
fi

if [ "$NO_REBOOT" = "1" ]; then
  log "RECOVER_NO_REBOOT: host Virtualization.Framework still stuck after cleanup; NO_REBOOT=1, emitting alert only"
  # Surface the alert through the APPLEWORM feedback pipeline so the overseer can
  # route a human or capability-gap action instead of rebooting silently.
  if [ -x "$MEM" ]; then
    alert_id="tart-vm-health-watchdog-no-reboot-$(date -u +%Y%m%dT%H%M%SZ)"
    sudo -u "$OWNER_USER" "$MEM" feedback action \
      -id "$alert_id" \
      -lead "tart-vm-health-watchdog" \
      -action-type capability \
      -target "tart-virtualization-framework-recovery" \
      -input "watchdog cleanup+retry failed; NO_REBOOT=1" \
      -cheap-filter "watchdog cleanup and retry failed before scheduling reboot" \
      -oracle "Virtualization.Framework healthy after manual intervention or host reboot" \
      -expected-artifact "tart exec guest-agent success on SIP-on base or watchdog HEALTHY log line" \
      -stop-rule "manual intervention or host reboot produces healthy Tart smoke, otherwise typed tart-vm blocker remains active" \
      -loop-kind proactive \
      -loop-trigger schedule \
      -progress-marker "tart-vm-health-watchdog NO_REBOOT alert emitted for consecutive_failures=$failures" 2>/dev/null &&
    sudo -u "$OWNER_USER" "$MEM" feedback observation \
      -id "$alert_id" \
      -lead "tart-vm-health-watchdog" \
      -outcome hold \
      -oracle-result "watchdog cleanup+retry failed with NO_REBOOT=1; consecutive_failures=$failures" \
      -artifact "$LOG" \
      -failure-class transient-infra \
      -failure-subtype tart-vm \
      -next-action retry-later \
      -memory-write "appleworm-mem intervene -tier loop -scope tart-vm-health-watchdog -change 'NO_REBOOT alert emitted after cleanup+retry failed'" 2>/dev/null || true
  fi
  exit 0
fi

log "RECOVER: host Virtualization.Framework appears stuck; scheduling reboot"
printf '%s\n' "$now" > "$MARKER"
# Give the log a chance to flush before the reboot.
sync
# Use shutdown -r so running services get a clean signal.
shutdown -r +1 "APPLEWORM tart-vm-health-watchdog: rebooting to recover stuck Virtualization.Framework" &
