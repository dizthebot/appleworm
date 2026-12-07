#!/bin/zsh -l
# APPLEWORM Tart VM runtime lock.
#
# Enforces the "exactly one APPLEWORM Tart VM running at a time" policy across all APPLEWORM
# components (verify-vm, health watchdog, base refresh, manual hunts). The existing
# tart-guard store lock protects base mutations; this lock protects the running-VM
# slot and enables SIP-state switching by stopping a running VM before a new one starts.
#
# Usage:
#   tart-vm-runtime-lock.sh [--preempt] [--wait] [--sip on|off] -- <command>
#
# Modes:
#   --preempt   Stop any running APPLEWORM-owned VM before running <command>. Default.
#               Use this when you need the slot now and can tolerate aborting a
#               running VM (e.g. verify-vm about to start a new trigger run).
#   --wait      Wait for any running APPLEWORM-owned VM to finish instead of stopping it.
#               Use this for advisory work that can be delayed (health watchdog,
#               base-refresh smoke tests) to avoid aborting an in-progress verify.
#   --sip on|off  SIP state of the VM you intend to run; informational for logs only.
#                 Preemption is currently APPLEWORM-wide, not SIP-specific, because Tart
#                 does not expose the source base of a running clone.
#
# The lock is held for the lifetime of <command>. When the command exits, the lock
# is released. If the lock cannot be acquired within APPLEWORM_TART_RUNTIME_LOCK_TIMEOUT,
# the script exits non-zero.
set -u

ROOT="${APPLEWORM_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
LOCKROOT="${APPLEWORM_TART_LOCK_ROOT:-/tmp/appleworm-tart-$(id -u)}"
LOCKDIR="${APPLEWORM_TART_RUNTIME_LOCKDIR:-$LOCKROOT/appleworm-tart-runtime.lock.d}"
TIMEOUT="${APPLEWORM_TART_RUNTIME_LOCK_TIMEOUT:-300}"
CLONE_PREFIX="${APPLEWORM_TART_CLONE_PREFIX:-appleworm-vm}"
TART="${APPLEWORM_REAL_TART:-$(command -v tart 2>/dev/null || echo /opt/homebrew/bin/tart)}"
MEM="${APPLEWORM_MEM_BIN:-$ROOT/bin/appleworm-mem}"
LAB_CONFIG="${APPLEWORM_LAB_RESOURCES_CONFIG:-$ROOT/config/lab-resources.yaml}"

usage() {
  echo "usage: $0 [--preempt] [--wait] [--sip on|off] -- <command>" >&2
  exit 2
}

MODE="preempt"
SIP=""
CMD=()
seen_dashdash=0
for arg in "$@"; do
  if (( seen_dashdash )); then
    CMD+=("$arg")
  elif [[ "$arg" == "--" ]]; then
    seen_dashdash=1
  elif [[ "$arg" == "--preempt" ]]; then
    MODE="preempt"
  elif [[ "$arg" == "--wait" ]]; then
    MODE="wait"
  elif [[ "$arg" == "--sip" ]]; then
    SIP="next"
  elif [[ "$SIP" == "next" ]]; then
    SIP="$arg"
  else
    usage
  fi
done
[[ ${#CMD[@]} -gt 0 ]] || usage

log() {
  echo "[tart-runtime-lock] $(date -u +%FT%TZ) $*" >&2
}

phase() {
  printf '{"type":"tart-runtime-lock-phase","phase":"%s","mode":"%s","sip":"%s","ts":"%s"}\n' \
    "$1" "$MODE" "${SIP:-}" "$(date -u +%FT%TZ)" >&2
}

protected_bases() {
  if [ -x "$MEM" ] && [ -f "$LAB_CONFIG" ]; then
    "$MEM" lab-resources -config "$LAB_CONFIG" -protected-tart-bases 2>/dev/null || true
  fi
}

running_appleworm_vms() {
  local protected
  protected="$(protected_bases)"
  _APPLEWORM_PROTECTED_BASES="$protected" "$TART" list --format json 2>/dev/null | \
    python3 -c "import json,sys,os; d=json.load(sys.stdin); protected=set(os.environ.get('_APPLEWORM_PROTECTED_BASES','').split()); print('\\n'.join(x.get('Name','') for x in d if x.get('Running') and (x.get('Name','').startswith('$CLONE_PREFIX-') or x.get('Name','').startswith('appleworm-') or x.get('Name','') in protected)))" 2>/dev/null
}

stop_running_vms() {
  local vm
  running_appleworm_vms | while IFS= read -r vm; do
    [[ -n "$vm" ]] || continue
    log "preempt: stopping running VM $vm"
    "$TART" stop "$vm" >/dev/null 2>&1 || true
  done
  # Wait until none are running, up to 60s.
  local waited=0
  while [[ -n "$(running_appleworm_vms)" ]] && (( waited < 60 )); do
    sleep 1
    waited=$((waited + 1))
  done
}

wait_running_vms() {
  local waited=0
  while [[ -n "$(running_appleworm_vms)" ]] && (( waited < TIMEOUT )); do
    log "wait: another APPLEWORM VM is running, waiting..."
    sleep 2
    waited=$((waited + 2))
  done
}

acquire_lock() {
  mkdir -p "$LOCKROOT" 2>/dev/null || true
  local waited=0
  while ! mkdir "$LOCKDIR" 2>/dev/null; do
    owner="$(cat "$LOCKDIR/owner.pid" 2>/dev/null || echo 0)"
    if [[ "$owner" =~ ^[0-9]+$ ]] && (( owner > 0 )) && kill -0 "$owner" 2>/dev/null; then
      if (( waited >= TIMEOUT )); then
        log "timeout: could not acquire runtime VM lock within ${TIMEOUT}s (owner pid=$owner)"
        return 1
      fi
      sleep 1
      waited=$((waited + 1))
      continue
    fi
    rm -f "$LOCKDIR/owner.pid" 2>/dev/null || true
    rmdir "$LOCKDIR" 2>/dev/null || true
  done
  printf '%s\n' "$$" > "$LOCKDIR/owner.pid"
  return 0
}

release_lock() {
  rm -f "$LOCKDIR/owner.pid" 2>/dev/null || true
  rmdir "$LOCKDIR" 2>/dev/null || true
}

phase "lock-wait"
if ! acquire_lock; then
  phase "lock-timeout"
  exit 3
fi
trap release_lock EXIT INT TERM

phase "fleet-prepare"
if [[ "$MODE" == "preempt" ]]; then
  stop_running_vms
else
  wait_running_vms
fi

phase "run"
"${CMD[@]}"
rc=$?
phase "done"
exit $rc
