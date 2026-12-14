#!/bin/bash
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root/work" "$TMP/root/logs" "$TMP/bin"
mkdir -p "$TMP/root/scripts"
cp "$ROOT/scripts/bounded-command.sh" "$TMP/root/scripts/bounded-command.sh"
cp "$ROOT/scripts/packer-stall-guard.sh" "$TMP/root/scripts/packer-stall-guard.sh"
chmod +x "$TMP/root/scripts/bounded-command.sh"
awk '/^acquire_run_lock \|\| exit/ { exit } { print }' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/refresh-functions.sh"
cat >"$TMP/bin/tart" <<'EOF'
#!/bin/bash
set -euo pipefail
printf '%s\n' "$*" >>"$APPLEWORM_TEST_TART_CALLS"
if [ "${APPLEWORM_TEST_TART_REQUIRE_STORE_LOCK:-0}" = 1 ] && [ ! -f "$APPLEWORM_TART_LOCKDIR/owner.pid" ]; then
  echo "Tart mutation ran without the store lock" >&2
  exit 42
fi
if [ "${APPLEWORM_TEST_TART_SLEEP_ON:-}" = "${1:-}" ]; then
  sleep "${APPLEWORM_TEST_TART_SLEEP_SEC:-30}"
fi
EOF
chmod +x "$TMP/bin/tart"
cat >"$TMP/bin/appleworm-mem" <<'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "$TMP/bin/appleworm-mem"
run_cleanup_case() {
  active="$1"
  expected="$2"
  calls="$TMP/${active//[^A-Za-z0-9]/_}.calls"
  : >"$calls"
  (
    export PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
    export APPLEWORM_TART_LOCK_ROOT="$TMP/locks" APPLEWORM_TEST_TART_CALLS="$calls"
    set --
    source "$TMP/refresh-functions.sh"
    ACTIVE_CANDIDATE="$active"
    cleanup
    trap - EXIT INT TERM
  )
  actual="$(cat "$calls")"
  [ "$actual" = "$expected" ] || {
    echo "active=$active expected calls '$expected', got '$actual'" >&2
    exit 1
  }
}
run_cleanup_case "macos-26.5.2-25f84-sipoff.candidate.15970" \
  $'stop macos-26.5.2-25f84-sipoff.candidate.15970\ndelete macos-26.5.2-25f84-sipoff.candidate.15970'
run_cleanup_case "appleworm-refresh-macos-26.5.2-25f84-sipon.15970" \
  $'stop appleworm-refresh-macos-26.5.2-25f84-sipon.15970\ndelete appleworm-refresh-macos-26.5.2-25f84-sipon.15970'
run_cleanup_case "macos-26.5.2-25f84-sipoff" ""

# Cleanup can run from the signal/exit trap while a Tart operation owns all
# three locks. It must not wait on its own store lock or leave the other locks.
python3 - "$TMP" <<'PYTEST'
import os
from pathlib import Path
import signal
import subprocess
import sys

tmp = Path(sys.argv[1])
for mode in ("direct", "signal"):
    locks = tmp / ("held-" + mode)
    calls = tmp / ("held-" + mode + ".calls")
    env = dict(os.environ, PATH=str(tmp / "bin") + os.pathsep + os.environ["PATH"],
               APPLEWORM_ROOT=str(tmp / "root"), APPLEWORM_MEM_BIN=str(tmp / "bin/appleworm-mem"),
               APPLEWORM_TART_LOCK_ROOT=str(locks), APPLEWORM_TEST_TART_CALLS=str(calls))
    script = r'''functions="$1"
mode="$2"
set --
source "$functions"
acquire_run_lock
acquire_runtime_lock
acquire_store_lock
ACTIVE_CANDIDATE="appleworm-refresh-macos-test-sipon.12345"
if [ "$mode" = signal ]; then
  kill -TERM "$$"
else
  cleanup
fi
'''
    proc = subprocess.Popen(["/bin/bash", "-c", script, "cleanup-test",
                             str(tmp / "refresh-functions.sh"), mode],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise AssertionError(f"{mode} cleanup deadlocked reacquiring its own store lock")
    assert proc.returncode == 0, (mode, proc.returncode, stdout, stderr)
    assert calls.read_text().splitlines() == [
        "stop appleworm-refresh-macos-test-sipon.12345",
        "delete appleworm-refresh-macos-test-sipon.12345",
    ], (mode, calls.read_text())
    assert not list(locks.glob("*.lock.d")), (mode, list(locks.iterdir()))
PYTEST

# The guard may reuse a parent's held lock, but a later child must acquire its
# own lock after the parent releases it. A stale exported marker bypasses that.
guard="$ROOT/scripts/tart-guard.sh"
(
  export PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/handoff-locks" APPLEWORM_TART_LOCKDIR="$TMP/handoff-locks/store.lock.d"
  export APPLEWORM_TEST_TART_CALLS="$TMP/handoff.calls" APPLEWORM_TEST_TART_REQUIRE_STORE_LOCK=1
  export APPLEWORM_PROTECTED_BASES="test-protected" HOME="$TMP/home"
  export APPLEWORM_TEST_REFRESH_FUNCTIONS="$TMP/refresh-functions.sh" APPLEWORM_TEST_GUARD="$guard"
  "$ROOT/scripts/bounded-command.sh" --deadline 5 -- /bin/bash -c '
    set --
    source "$APPLEWORM_TEST_REFRESH_FUNCTIONS"
    export APPLEWORM_REAL_TART="$TART"
    acquire_store_lock
    "$APPLEWORM_TEST_GUARD" set test-candidate --cpu 4
    release_store_lock
    "$APPLEWORM_TEST_GUARD" set test-candidate --cpu 4
    [ "${APPLEWORM_TART_LIFECYCLE_LOCK_HELD:-0}" != 1 ]
    [ ! -d "$STORE_LOCKDIR" ]
    trap - EXIT INT TERM
  '
)
[ "$(wc -l < "$TMP/handoff.calls" | tr -d ' ')" = 2 ] || {
  echo "expected one guarded mutation while held and one after release" >&2
  exit 1
}

calls="$TMP/bounded-stop.calls"
: >"$calls"
(
  export PATH="$TMP/bin:/usr/bin:/bin:/usr/sbin:/sbin" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks" APPLEWORM_TEST_TART_CALLS="$calls"
  export APPLEWORM_TART_BASE_REFRESH_TART_STOP_TIMEOUT_SEC=1 APPLEWORM_TEST_TART_SLEEP_ON=stop APPLEWORM_TEST_TART_SLEEP_SEC=30
  set --
  source "$TMP/refresh-functions.sh"
  safe_delete_candidate "appleworm-refresh-macos-26.5.2-25f84-sipon.15970"
  trap - EXIT INT TERM
)
grep -q '^stop appleworm-refresh-macos-26.5.2-25f84-sipon.15970$' "$calls" || {
  echo "bounded cleanup did not call tart stop" >&2
  exit 1
}
grep -q '^delete appleworm-refresh-macos-26.5.2-25f84-sipon.15970$' "$calls" || {
  echo "bounded cleanup did not continue to tart delete after stop timeout" >&2
  exit 1
}
grep -q '^DEADLINE_EXCEEDED=1$' "$TMP/root/logs/tart-base-refresh.log" || {
  echo "bounded cleanup did not preserve the stop timeout oracle marker" >&2
  exit 1
}

mkdir -p "$TMP/home/.tart/vms/old-sipoff"
: >"$TMP/home/.tart/vms/old-sipoff/nvram.bin"
set +e
(
  export PATH="$TMP/bin:$PATH" HOME="$TMP/home" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks" APPLEWORM_TEST_TART_CALLS="$TMP/sipoff-blocker.calls"
  set --
  source "$TMP/refresh-functions.sh"
  printf '%s\n' '{"class":"host-exact-guest-agent-source-verify-failed","host_build":"25F84"}' >"$BLOCKER"
  safe_delete_candidate() { :; }
  run_tart_locked() {
    if [ "${1:-}" = clone ]; then
      mkdir -p "$HOME/.tart/vms/$3"
    fi
  }
  verify_base() { return 1; }
  create_sipoff_candidate \
    "macos-26.5.2-25f84-sipoff" \
    "macos-26.5.2-25f84-sipon" \
    "26.5.2" \
    "25F84" \
    "old-sipoff"
)
rc=$?
set -e
[ "$rc" -eq 1 ] || {
  echo "expected failed SIP-off candidate rc=1, got rc=$rc" >&2
  exit 1
}
python3 - "$TMP/root/work/tart-base-refresh.blocker.json" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["class"] == "sipoff-guest-agent-verify-failed", data
assert data["host_version"] == "26.5.2", data
assert data["host_build"] == "25F84", data
assert "macos-26.5.2-25f84-sipon" in data["reason"], data
assert "old-sipoff" in data["reason"], data
assert "SIP-off" in data["next_action"], data
PY

echo "tart base refresh candidate cleanup tests passed"
